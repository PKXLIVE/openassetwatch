"""Gated PostgreSQL tests for operator access (checkpoint 1).

Each test creates and drops its own randomly named database, applies the
packaged migrations, and calls the real application over HTTP on a loopback
port. Cookies are handled here, not by a client library, so the exact
``Set-Cookie`` attributes the backend sends are asserted and only cookies the
test chooses are sent back.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import threading
import time
import unittest
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator
from unittest.mock import patch
from uuid import uuid4

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.pool import NullPool

from app import operator_access as oa
from app import operator_access_store as store_module
from app.operator_access_store import SqlOperatorAccessStore, database_clock
from app.operator_bootstrap import main as bootstrap_main
from app.schema_migrations import migrate_database_schema
from tests.http_server import LiveServer

ENABLED = os.getenv("OPENASSETWATCH_OPERATOR_ACCESS_POSTGRES_TEST") == "1"
DATABASE_NAME = re.compile(r"^openassetwatch_operator_test_[0-9a-f]{16}$")
ORIGIN = "https://oaw.test"
ADMIN_PASSWORD = "administrator passphrase"
TEMPORARY = "temporary passphrase 1"
CHOSEN = "my own long passphrase"


class Reply:
    def __init__(self, status: int, headers: list[tuple[str, str]], raw: bytes) -> None:
        self.status = status
        self.headers = headers
        self.raw = raw
        try:
            self.body: Any = json.loads(raw) if raw else None
        except ValueError:
            self.body = raw

    def header(self, name: str) -> str | None:
        values = [value for key, value in self.headers if key.lower() == name.lower()]
        return values[-1] if values else None

    def set_cookies(self) -> dict[str, str]:
        found = {}
        for key, value in self.headers:
            if key.lower() == "set-cookie":
                found[value.split("=", 1)[0]] = value
        return found

    @property
    def code(self) -> str | None:
        return self.body.get("code") if isinstance(self.body, dict) else None


class Browser:
    """One user agent: keeps the cookies the server sets and the CSRF token it was given."""

    def __init__(self, server: LiveServer, *, origin: str | None = ORIGIN, user_agent: str = "test-browser") -> None:
        self.host, self.port = server.base.removeprefix("http://").split(":")
        self.origin = origin
        self.user_agent = user_agent
        self.cookies: dict[str, str] = {}
        self.csrf: str | None = None

    def call(self, method: str, path: str, body: Any = None, *, csrf: str | None | bool = True,
             headers: dict[str, str] | None = None, origin: str | None | bool = True) -> Reply:
        sent = {"User-Agent": self.user_agent}
        if body is not None:
            sent["Content-Type"] = "application/json"
        if self.cookies:
            sent["Cookie"] = "; ".join(f"{name}={value}" for name, value in self.cookies.items())
        if origin is True and self.origin:
            sent["Origin"] = self.origin
        elif isinstance(origin, str):
            sent["Origin"] = origin
        if csrf is True and self.csrf:
            sent[oa.CSRF_HEADER] = self.csrf
        elif isinstance(csrf, str):
            sent[oa.CSRF_HEADER] = csrf
        sent.update(headers or {})
        connection = http.client.HTTPConnection(self.host, int(self.port), timeout=30)
        try:
            connection.request(method, "/api/v1" + path, body=json.dumps(body) if body is not None else None,
                               headers=sent)
            response = connection.getresponse()
            reply = Reply(response.status, response.getheaders(), response.read())
        finally:
            connection.close()
        for name, value in reply.set_cookies().items():
            cookie_value = value.split(";", 1)[0].split("=", 1)[1].strip('"')
            if re.search(r"(?i)max-age=0\b", value):
                self.cookies.pop(name, None)
            else:
                self.cookies[name] = cookie_value
        if isinstance(reply.body, dict) and "csrf_token" in reply.body:
            self.csrf = reply.body["csrf_token"]
        return reply

    def login(self, username: str, password: str) -> Reply:
        challenge = self.call("GET", "/auth/login-challenge")
        return self.call("POST", "/auth/login", {"username": username, "password": password},
                         csrf=challenge.body["login_token"])

    @property
    def session_cookie(self) -> str | None:
        return self.cookies.get(oa.SESSION_COOKIE)


@unittest.skipUnless(ENABLED, "requires an explicitly isolated disposable PostgreSQL server")
class OperatorAccessPostgresTests(unittest.TestCase):
    admin_engine: Engine
    database_engine: Engine

    def setUp(self) -> None:
        parsed = make_url(os.environ["DATABASE_URL"])
        self.database_name = f"openassetwatch_operator_test_{uuid4().hex[:16]}"
        self.assertRegex(self.database_name, DATABASE_NAME)
        self.admin_engine = create_engine(parsed.set(database="postgres"), isolation_level="AUTOCOMMIT",
                                          poolclass=NullPool)
        with self.admin_engine.connect() as connection:
            connection.exec_driver_sql(f'CREATE DATABASE "{self.database_name}"')
        self.database_engine = create_engine(parsed.set(database=self.database_name), poolclass=NullPool)
        migrate_database_schema(self.database_engine)
        self.offset = timedelta(0)
        self.patchers = [
            patch("app.database.get_engine", return_value=self.database_engine),
            patch("app.database.ensure_database_schema"),
            patch("app.operator_access_api._store", side_effect=lambda: SqlOperatorAccessStore(clock=self._clock)),
            patch.dict(os.environ, {oa.TRUSTED_ORIGINS_ENV: ORIGIN}),
        ]
        for patcher in self.patchers:
            patcher.start()
        with self.database_engine.begin() as connection:
            connection.execute(text("INSERT INTO sites (site_id, name) VALUES ('site-a', 'Site A'), "
                                    "('site-b', 'Site B')"))
        self.store = SqlOperatorAccessStore(clock=self._clock)
        self.admin_id = self.store.bootstrap_administrator(
            username="admin", display_name="Administrator", password_hash=oa.hash_password(ADMIN_PASSWORD))
        from app.main import app

        self.server = LiveServer(app).__enter__()

    def _clock(self, connection: Any) -> datetime:
        return database_clock(connection) + self.offset

    def tearDown(self) -> None:
        self.server.__exit__(None, None, None)
        for patcher in reversed(self.patchers):
            patcher.stop()
        self.database_engine.dispose()
        self.assertRegex(self.database_name, DATABASE_NAME)
        with self.admin_engine.connect() as connection:
            connection.exec_driver_sql(f'DROP DATABASE IF EXISTS "{self.database_name}" WITH (FORCE)')
        self.admin_engine.dispose()

    # ----- helpers -----------------------------------------------------------

    def browser(self, **kwargs: Any) -> Browser:
        return Browser(self.server, **kwargs)

    def admin(self) -> Browser:
        browser = self.browser()
        self.assertEqual(browser.login("admin", ADMIN_PASSWORD).status, 200)
        return browser

    def create(self, admin: Browser, username: str, *, administrator: bool = False) -> dict[str, Any]:
        reply = admin.call("POST", "/admin/operators", {"username": username, "display_name": username.title(),
                                                        "temporary_password": TEMPORARY,
                                                        "administrator": administrator})
        self.assertEqual(reply.status, 201, reply.body)
        return reply.body

    def ready_operator(self, admin: Browser, username: str, *, site: str | None = None, role: str = "viewer",
                       administrator: bool = False) -> tuple[dict[str, Any], Browser]:
        """An operator who has replaced the temporary password, with an optional site grant."""

        summary = self.create(admin, username, administrator=administrator)
        if site:
            summary = admin.call("POST", f"/admin/operators/{summary['operator_id']}/site-grants",
                                 {"expected_revision": summary["revision"], "site_id": site, "role": role}).body
        browser = self.browser()
        self.assertEqual(browser.login(username, TEMPORARY).status, 200)
        changed = browser.call("POST", "/auth/password", {"current_password": TEMPORARY, "new_password": CHOSEN})
        self.assertEqual(changed.status, 200, changed.body)
        return admin.call("GET", f"/admin/operators/{summary['operator_id']}").body, browser

    def rows(self, sql: str, **params: Any) -> list[dict[str, Any]]:
        with self.database_engine.connect() as connection:
            return [dict(row) for row in connection.execute(text(sql), params).mappings().all()]

    def events(self, event_type: str) -> list[dict[str, Any]]:
        return self.rows("SELECT * FROM operator_auth_events WHERE event_type = :t ORDER BY event_id", t=event_type)

    def assertRefused(self, reply: Reply, status: int, code: str | None) -> None:
        self.assertEqual((reply.status, reply.code), (status, code), reply.body)
        self.assertEqual(reply.header("Cache-Control"), "no-store")

    # ----- login challenge and cookies -----------------------------------------

    def test_the_login_challenge_sets_a_host_only_strict_http_only_secure_cookie(self) -> None:
        browser = self.browser()
        reply = browser.call("GET", "/auth/login-challenge")
        self.assertEqual(reply.status, 200)
        self.assertRegex(reply.body["login_token"], r"^[0-9a-f]{64}$")
        self.assertIn("expires_at", reply.body)
        cookie = reply.set_cookies()[oa.LOGIN_COOKIE]
        for attribute in ("HttpOnly", "Secure", "SameSite=strict", "Path=/", "Max-Age=600"):
            self.assertIn(attribute.lower(), cookie.lower())
        self.assertNotIn("domain=", cookie.lower())
        self.assertNotIn(reply.body["login_token"], cookie)
        self.assertEqual(reply.header("Cache-Control"), "no-store")

    def test_login_sets_the_session_cookie_and_returns_the_session_view(self) -> None:
        browser = self.browser()
        reply = browser.login("admin", ADMIN_PASSWORD)
        self.assertEqual(reply.status, 200, reply.body)
        cookie = reply.set_cookies()[oa.SESSION_COOKIE]
        for attribute in ("HttpOnly", "Secure", "SameSite=strict", "Path=/", "Max-Age=28800"):
            self.assertIn(attribute.lower(), cookie.lower())
        self.assertNotIn("domain=", cookie.lower())
        self.assertRegex(reply.set_cookies()[oa.LOGIN_COOKIE], r"(?i)max-age=0")
        view = reply.body
        self.assertEqual(set(view), {"account", "administrator", "global_permissions", "sites", "csrf_token",
                                     "authenticated_at", "idle_expires_at", "expires_at"})
        self.assertEqual(view["account"], {"operator_id": self.admin_id, "username": "admin",
                                           "display_name": "Administrator", "must_change_password": False})
        self.assertTrue(view["administrator"])
        self.assertIn("operators.manage", view["global_permissions"])
        self.assertEqual([(site["site_id"], site["name"]) for site in view["sites"]],
                         [("site-a", "Site A"), ("site-b", "Site B")])
        authenticated = datetime.fromisoformat(view["authenticated_at"])
        self.assertEqual(datetime.fromisoformat(view["idle_expires_at"]) - authenticated, oa.IDLE_TIMEOUT)
        self.assertEqual(datetime.fromisoformat(view["expires_at"]) - authenticated, oa.ABSOLUTE_TIMEOUT)
        # Only a digest of the cookie is stored, and the CSRF token not at all.
        stored = self.rows("SELECT * FROM operator_sessions")
        self.assertEqual(len(stored), 1)
        self.assertEqual(stored[0]["token_digest"], oa.token_digest(browser.session_cookie))
        self.assertNotIn(browser.session_cookie, json.dumps(stored, default=str))
        self.assertNotIn(view["csrf_token"], json.dumps(stored, default=str))
        self.assertEqual(stored[0]["user_agent"], "test-browser")
        self.assertNotIn("scrypt", reply.raw.decode())
        self.assertNotIn("password_hash", reply.raw.decode())
        self.assertEqual(len(self.events("login-succeeded")), 1)

    def test_unknown_users_wrong_passwords_and_disabled_accounts_get_one_identical_refusal(self) -> None:
        admin = self.admin()
        operator = self.create(admin, "dora")
        admin.call("POST", f"/admin/operators/{operator['operator_id']}/disable",
                   {"expected_revision": operator["revision"], "reason": "left"})
        replies = [self.browser().login(*pair) for pair in
                   [("nobody", ADMIN_PASSWORD), ("admin", "wrong passphrase!"), ("dora", TEMPORARY), ("x", "y" * 12)]]
        for reply in replies:
            self.assertRefused(reply, 401, "invalid_credentials")
            self.assertNotIn(oa.SESSION_COOKIE, reply.set_cookies())
        self.assertEqual({reply.raw for reply in replies}, {replies[0].raw})
        failures = self.events("login-failed")
        self.assertEqual(len(failures), 4)
        self.assertEqual([row["operator_id"] for row in failures], [None, self.admin_id, operator["operator_id"], None])
        self.assertTrue(all(re.fullmatch(r"[0-9a-f]{64}", row["attempt_key"]) for row in failures))
        self.assertNotIn("nobody", json.dumps(failures, default=str))

    def test_login_needs_the_challenge_cookie_its_token_and_a_trusted_origin(self) -> None:
        body = {"username": "admin", "password": ADMIN_PASSWORD}
        fresh = self.browser()
        self.assertRefused(fresh.call("POST", "/auth/login", body, csrf="0" * 64), 403, "csrf_failed")
        browser = self.browser()
        token = browser.call("GET", "/auth/login-challenge").body["login_token"]
        self.assertRefused(browser.call("POST", "/auth/login", body, csrf=False), 403, "csrf_failed")
        self.assertRefused(browser.call("POST", "/auth/login", body, csrf="0" * 64), 403, "csrf_failed")
        # A token issued to another browser does not match this one's cookie.
        other = self.browser().call("GET", "/auth/login-challenge").body["login_token"]
        self.assertRefused(browser.call("POST", "/auth/login", body, csrf=other), 403, "csrf_failed")
        self.assertRefused(browser.call("POST", "/auth/login", body, csrf=token, origin=False), 403, "csrf_failed")
        self.assertRefused(browser.call("POST", "/auth/login", body, csrf=token, origin="https://evil.test"),
                           403, "csrf_failed")
        self.assertEqual(self.rows("SELECT * FROM operator_sessions"), [])
        self.assertEqual(browser.call("POST", "/auth/login", body, csrf=token).status, 200)

    def test_with_no_trusted_origin_configured_every_post_is_refused(self) -> None:
        browser = self.browser()
        token = browser.call("GET", "/auth/login-challenge").body["login_token"]
        with patch.dict(os.environ, {oa.TRUSTED_ORIGINS_ENV: ""}):
            reply = browser.call("POST", "/auth/login", {"username": "admin", "password": ADMIN_PASSWORD}, csrf=token)
        self.assertRefused(reply, 403, "csrf_failed")

    def test_repeated_refusals_for_one_username_are_rate_limited_with_retry_after(self) -> None:
        for _ in range(5):
            self.assertRefused(self.browser().login("Admin", "wrong passphrase!"), 401, "invalid_credentials")
        limited = self.browser().login("admin", ADMIN_PASSWORD)
        self.assertRefused(limited, 429, "rate_limited")
        self.assertTrue(1 <= int(limited.header("Retry-After")) <= 15 * 60 + 1)
        # Another account is not affected, and the limit lifts when the window passes.
        self.offset = timedelta(minutes=16)
        self.assertEqual(self.browser().login("admin", ADMIN_PASSWORD).status, 200)

    def test_repeated_refusals_from_one_client_address_are_rate_limited(self) -> None:
        for index in range(20):
            self.assertRefused(self.browser().login(f"user{index:02d}", "wrong passphrase!"), 401,
                               "invalid_credentials")
        self.assertRefused(self.browser().login("admin", ADMIN_PASSWORD), 429, "rate_limited")

    def test_a_saturated_password_hashing_gate_answers_authentication_busy(self) -> None:
        browser = self.browser()
        token = browser.call("GET", "/auth/login-challenge").body["login_token"]
        with patch.object(oa.HASH_GATE, "try_enter", return_value=False):
            reply = browser.call("POST", "/auth/login", {"username": "admin", "password": ADMIN_PASSWORD}, csrf=token)
        self.assertRefused(reply, 429, "authentication_busy")
        self.assertEqual(reply.header("Retry-After"), "1")

    def test_a_request_with_both_a_session_and_the_administrative_token_is_ambiguous(self) -> None:
        admin = self.admin()
        reply = admin.call("GET", "/auth/session", headers={"X-OpenAssetWatch-Admin-Token": "anything"})
        self.assertRefused(reply, 400, "ambiguous_principal")
        self.assertRefused(admin.call("GET", "/admin/operators", headers={"X-OpenAssetWatch-Admin-Token": "x"}),
                           400, "ambiguous_principal")
        # The token alone is not a session.
        bare = self.browser()
        self.assertRefused(bare.call("GET", "/admin/operators", headers={"X-OpenAssetWatch-Admin-Token": "x"}),
                           401, "authentication_required")

    # ----- sessions ------------------------------------------------------------

    def test_without_a_cookie_authentication_is_required_and_a_dead_cookie_has_expired(self) -> None:
        browser = self.browser()
        self.assertRefused(browser.call("GET", "/auth/session"), 401, "authentication_required")
        browser.cookies[oa.SESSION_COOKIE] = "not-a-session"
        self.assertRefused(browser.call("GET", "/auth/session"), 401, "session_expired")

    def test_an_idle_session_expires_and_reading_the_session_does_not_keep_it_alive(self) -> None:
        browser = self.admin()
        self.offset = timedelta(minutes=29)
        self.assertEqual(browser.call("GET", "/auth/session").status, 200)
        self.offset = timedelta(minutes=30, seconds=1)
        self.assertRefused(browser.call("GET", "/auth/session"), 401, "session_expired")

    def test_activity_extends_the_idle_expiry_but_never_past_the_absolute_expiry(self) -> None:
        browser = self.admin()
        for minutes in range(25, 8 * 60, 25):
            self.offset = timedelta(minutes=minutes)
            self.assertEqual(browser.call("GET", "/auth/sessions").status, 200, minutes)
        view = browser.call("GET", "/auth/session").body
        self.assertEqual(view["idle_expires_at"], view["expires_at"])
        self.offset = timedelta(hours=8, seconds=1)
        self.assertRefused(browser.call("GET", "/auth/sessions"), 401, "session_expired")

    def test_logout_needs_the_csrf_token_and_ends_the_session(self) -> None:
        browser = self.admin()
        cookie = browser.session_cookie
        self.assertRefused(browser.call("POST", "/auth/logout", csrf=False), 403, "csrf_failed")
        self.assertRefused(browser.call("POST", "/auth/logout", csrf="0" * 64), 403, "csrf_failed")
        self.assertRefused(browser.call("POST", "/auth/logout", origin="https://evil.test"), 403, "csrf_failed")
        reply = browser.call("POST", "/auth/logout")
        self.assertEqual(reply.status, 204)
        self.assertRegex(reply.set_cookies()[oa.SESSION_COOKIE], r"(?i)max-age=0")
        browser.cookies[oa.SESSION_COOKIE] = cookie
        self.assertRefused(browser.call("GET", "/auth/session"), 401, "session_expired")
        self.assertEqual(self.rows("SELECT revocation_reason FROM operator_sessions"), [{"revocation_reason": "logout"}])
        self.assertEqual(len(self.events("logout")), 1)

    def test_reauthentication_rotates_the_cookie_and_csrf_token_and_restarts_the_clock(self) -> None:
        browser = self.admin()
        old_cookie, old_csrf = browser.session_cookie, browser.csrf
        self.offset = timedelta(minutes=10)
        self.assertRefused(browser.call("POST", "/auth/reauthenticate", {"password": "wrong passphrase!"}),
                           401, "invalid_credentials")
        reply = browser.call("POST", "/auth/reauthenticate", {"password": ADMIN_PASSWORD})
        self.assertEqual(reply.status, 200, reply.body)
        self.assertNotEqual(browser.session_cookie, old_cookie)
        self.assertNotEqual(browser.csrf, old_csrf)
        self.assertGreater(datetime.fromisoformat(reply.body["authenticated_at"]) - timedelta(minutes=10),
                           datetime.fromisoformat(reply.body["expires_at"]) - oa.ABSOLUTE_TIMEOUT)
        # The old cookie and the old CSRF token no longer work.
        stale = self.browser()
        stale.cookies[oa.SESSION_COOKIE] = old_cookie
        self.assertRefused(stale.call("GET", "/auth/session"), 401, "session_expired")
        self.assertRefused(browser.call("POST", "/auth/logout", csrf=old_csrf), 403, "csrf_failed")
        self.assertEqual(len(self.rows("SELECT * FROM operator_sessions")), 1)
        self.assertEqual(len(self.events("reauthentication-failed")), 1)

    def test_repeated_reauthentication_refusals_are_rate_limited(self) -> None:
        browser = self.admin()
        for _ in range(5):
            self.assertRefused(browser.call("POST", "/auth/reauthenticate", {"password": "wrong passphrase!"}),
                               401, "invalid_credentials")
        limited = browser.call("POST", "/auth/reauthenticate", {"password": ADMIN_PASSWORD})
        self.assertRefused(limited, 429, "rate_limited")
        self.assertIsNotNone(limited.header("Retry-After"))

    # ----- concurrency: credential rotation --------------------------------------

    @contextmanager
    def stalled_first_session_read(self, arrived: threading.Event, release: threading.Event) -> Iterator[None]:
        """Hold the first request to read its session until ``release``, after it has read it."""

        original = SqlOperatorAccessStore.resolve_session
        seen: list[int] = []
        guard = threading.Lock()

        def resolve(store: SqlOperatorAccessStore, token: str, **kwargs: Any) -> Any:
            result = original(store, token, **kwargs)
            with guard:
                first = not seen
                seen.append(1)
            if first:
                arrived.set()
                release.wait(20)
            return result

        with patch.object(SqlOperatorAccessStore, "resolve_session", resolve):
            yield

    def stale_against(self, browser: Browser, stale_path: str, stale_body: dict[str, Any],
                      fresh: Any) -> tuple[Reply, Reply]:
        """Run a request on ``browser``'s session that read the session before ``fresh`` ran and finished."""

        twin = self.browser()
        twin.cookies, twin.csrf = dict(browser.cookies), browser.csrf
        arrived, release = threading.Event(), threading.Event()
        result: dict[str, Reply] = {}
        with self.stalled_first_session_read(arrived, release):
            thread = threading.Thread(target=lambda: result.update(stale=twin.call("POST", stale_path, stale_body)))
            thread.start()
            self.assertTrue(arrived.wait(20))
            newer = fresh()
            release.set()
            thread.join(30)
        return result["stale"], newer

    def assertOnlySessionIs(self, browser: Browser) -> None:
        live = self.rows("SELECT token_digest FROM operator_sessions WHERE revoked_at IS NULL")
        self.assertEqual(live, [{"token_digest": oa.token_digest(browser.session_cookie)}])
        self.assertEqual(browser.call("GET", "/auth/session").status, 200)

    def test_a_stale_reauthentication_cannot_replace_a_newer_rotation(self) -> None:
        browser = self.admin()
        stale, newer = self.stale_against(
            browser, "/auth/reauthenticate", {"password": ADMIN_PASSWORD},
            lambda: browser.call("POST", "/auth/reauthenticate", {"password": ADMIN_PASSWORD}))
        self.assertEqual(newer.status, 200, newer.body)
        self.assertRefused(stale, 401, "session_expired")
        self.assertOnlySessionIs(browser)
        self.assertEqual(len(self.events("reauthentication-succeeded")), 1)

    def test_a_reauthentication_verified_before_a_password_change_cannot_rotate_after_it(self) -> None:
        browser = self.admin()
        stale, newer = self.stale_against(
            browser, "/auth/reauthenticate", {"password": ADMIN_PASSWORD},
            lambda: browser.call("POST", "/auth/password",
                                 {"current_password": ADMIN_PASSWORD, "new_password": CHOSEN}))
        self.assertEqual(newer.status, 200, newer.body)
        self.assertRefused(stale, 401, "session_expired")
        self.assertOnlySessionIs(browser)
        self.assertEqual(len(self.events("reauthentication-succeeded")), 0)
        self.assertRefused(self.browser().login("admin", ADMIN_PASSWORD), 401, "invalid_credentials")
        self.assertEqual(self.browser().login("admin", CHOSEN).status, 200)

    def test_a_stale_password_change_cannot_replace_a_newer_rotation(self) -> None:
        browser = self.admin()
        stale, newer = self.stale_against(
            browser, "/auth/password", {"current_password": ADMIN_PASSWORD, "new_password": CHOSEN},
            lambda: browser.call("POST", "/auth/reauthenticate", {"password": ADMIN_PASSWORD}))
        self.assertEqual(newer.status, 200, newer.body)
        self.assertRefused(stale, 401, "session_expired")
        self.assertOnlySessionIs(browser)
        self.assertEqual(len(self.events("password-changed")), 0)
        self.assertEqual(self.browser().login("admin", ADMIN_PASSWORD).status, 200)

    # ----- concurrency: failure limits ------------------------------------------

    @contextmanager
    def wide_hash_gate(self) -> Iterator[None]:
        """Let every concurrent request hash at once, so only the database can enforce the limits."""

        with patch("app.operator_access_api.HASH_GATE", oa.HashGate(64)):
            yield

    @staticmethod
    def at_once(calls: list[Any]) -> list[Reply]:
        barrier = threading.Barrier(len(calls))
        replies: list[Any] = [None] * len(calls)

        def run(index: int) -> None:
            barrier.wait()
            replies[index] = calls[index]()

        threads = [threading.Thread(target=run, args=(index,)) for index in range(len(calls))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(120)
        return replies

    def logins_at_once(self, attempts: list[tuple[str, str]]) -> list[Reply]:
        browsers = [self.browser() for _ in attempts]
        tokens = [browser.call("GET", "/auth/login-challenge").body["login_token"] for browser in browsers]
        return self.at_once([
            (lambda browser=browser, token=token, username=username, password=password: browser.call(
                "POST", "/auth/login", {"username": username, "password": password}, csrf=token))
            for browser, token, (username, password) in zip(browsers, tokens, attempts)
        ])

    def assertLimited(self, replies: list[Reply], allowed: int) -> None:
        outcomes = Counter((reply.status, reply.code) for reply in replies)
        self.assertEqual(outcomes, Counter({(401, "invalid_credentials"): allowed,
                                            (429, "rate_limited"): len(replies) - allowed}), outcomes)
        for reply in replies:
            if reply.status == 429:
                self.assertTrue(1 <= int(reply.header("Retry-After")) <= 15 * 60 + 1, reply.header("Retry-After"))

    def test_concurrent_refusals_for_one_username_stop_at_the_limit(self) -> None:
        with self.wide_hash_gate():
            replies = self.logins_at_once([("admin", "wrong passphrase!")] * 12)
        self.assertLimited(replies, 5)
        self.assertEqual(len(self.events("login-failed")), 5)
        self.assertRefused(self.browser().login("admin", ADMIN_PASSWORD), 429, "rate_limited")
        self.offset = timedelta(minutes=16)
        self.assertEqual(self.browser().login("admin", ADMIN_PASSWORD).status, 200)

    def test_concurrent_refusals_from_one_client_address_stop_at_the_limit(self) -> None:
        with self.wide_hash_gate():
            replies = self.logins_at_once([(f"user{index:02d}", "wrong passphrase!") for index in range(26)])
        self.assertLimited(replies, 20)
        self.assertEqual(len(self.events("login-failed")), 20)
        self.assertRefused(self.browser().login("admin", ADMIN_PASSWORD), 429, "rate_limited")
        self.offset = timedelta(minutes=16)
        self.assertEqual(self.browser().login("admin", ADMIN_PASSWORD).status, 200)

    def test_concurrent_reauthentication_refusals_stop_at_the_limit(self) -> None:
        browser = self.admin()
        with self.wide_hash_gate():
            replies = self.at_once([
                lambda: browser.call("POST", "/auth/reauthenticate", {"password": "wrong passphrase!"})
                for _ in range(9)])
        self.assertLimited(replies, 5)
        self.assertEqual(len(self.events("reauthentication-failed")), 5)
        self.assertRefused(browser.call("POST", "/auth/reauthenticate", {"password": ADMIN_PASSWORD}),
                           429, "rate_limited")
        self.offset = timedelta(minutes=16)
        self.assertEqual(browser.call("POST", "/auth/reauthenticate", {"password": ADMIN_PASSWORD}).status, 200)

    # ----- password hash cost ------------------------------------------------------

    def test_a_password_hashed_at_the_earlier_cost_signs_in_and_is_rehashed(self) -> None:
        salt = b"\x02" * 16
        digest = oa.hashlib.scrypt(ADMIN_PASSWORD.encode("utf-8"), salt=salt, n=1 << 15, r=8, p=1,
                                   maxmem=64 << 20, dklen=32)
        legacy = "$".join(("scrypt", "v1", "n=32768,r=8,p=1", oa._b64(salt), oa._b64(digest)))
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE operator_accounts SET password_hash = :h WHERE operator_id = :id"),
                               {"h": legacy, "id": self.admin_id})
        before = self.rows("SELECT revision, password_changed_at FROM operator_accounts")
        self.assertEqual(self.browser().login("admin", ADMIN_PASSWORD).status, 200)
        stored = self.rows("SELECT password_hash FROM operator_accounts")[0]["password_hash"]
        self.assertTrue(stored.startswith("scrypt$v1$n=32768,r=8,p=3$"), stored[:30])
        self.assertTrue(oa.verify_password(ADMIN_PASSWORD, stored))
        # Rehashing is not a password change.
        self.assertEqual(self.rows("SELECT revision, password_changed_at FROM operator_accounts"), before)
        self.assertEqual(self.browser().login("admin", ADMIN_PASSWORD).status, 200)
        self.assertRefused(self.browser().login("admin", "wrong passphrase!"), 401, "invalid_credentials")

    # ----- idle expiry ---------------------------------------------------------------

    def idle_expiry(self, browser: Browser) -> datetime:
        rows = self.rows("SELECT idle_expires_at FROM operator_sessions WHERE token_digest = :d",
                         d=oa.token_digest(browser.session_cookie))
        return rows[0]["idle_expires_at"]

    def test_only_successful_activity_extends_the_idle_expiry(self) -> None:
        admin = self.admin()
        summary, viewer = self.ready_operator(admin, "vera")
        self.offset = timedelta(minutes=10)
        unknown_operator = "/admin/operators/opr_" + "0" * 32
        unknown_session = "/auth/sessions/ses_" + "0" * 32 + "/revoke"
        refused = [
            ("passive session read", viewer, lambda: viewer.call("GET", "/auth/session"), 200),
            ("missing CSRF token", viewer, lambda: viewer.call("POST", "/auth/logout", csrf=False), 403),
            ("stale CSRF token", viewer, lambda: viewer.call("POST", "/auth/sessions/" + "x" * 3 + "/revoke",
                                                              csrf="0" * 64), 403),
            ("untrusted origin", viewer, lambda: viewer.call("POST", "/auth/logout", origin="https://evil.test"),
             403),
            ("unauthorized administration read", viewer, lambda: viewer.call("GET", "/admin/operators"), 403),
            ("unauthorized administration write", viewer, lambda: viewer.call(
                "POST", f"/admin/operators/{summary['operator_id']}/disable",
                {"expected_revision": summary["revision"], "reason": "x"}), 403),
            ("administration without recent authentication", admin, lambda: admin.call(
                "POST", f"/admin/operators/{summary['operator_id']}/disable",
                {"expected_revision": summary["revision"], "reason": "x"}), 403),
            ("unknown operator", admin, lambda: admin.call("GET", unknown_operator), 404),
            ("unknown session", viewer, lambda: viewer.call("POST", unknown_session), 404),
            ("malformed body", viewer, lambda: viewer.call("POST", "/auth/reauthenticate", {"pw": 1}), 422),
        ] + [
            (f"wrong password {index}", viewer,
             lambda: viewer.call("POST", "/auth/reauthenticate", {"password": "wrong passphrase!"}), 401)
            for index in range(5)
        ] + [
            ("rate limited", viewer, lambda: viewer.call("POST", "/auth/reauthenticate", {"password": CHOSEN}), 429),
        ]
        for name, browser, request, status in refused:
            with self.subTest(name):
                before = self.idle_expiry(browser)
                reply = request()
                self.assertEqual(reply.status, status, reply.body)
                self.assertEqual(self.idle_expiry(browser), before)
        for browser in (viewer, admin):
            before = self.idle_expiry(browser)
            self.assertEqual(browser.call("GET", "/auth/sessions").status, 200)
            self.assertGreater(self.idle_expiry(browser), before)

    def test_a_password_change_checks_policy_and_the_current_password_and_ends_other_sessions(self) -> None:
        browser = self.admin()
        other = self.admin()
        self.assertRefused(browser.call("POST", "/auth/password", {"current_password": ADMIN_PASSWORD,
                                                                    "new_password": "short"}), 400, "password_policy")
        self.assertRefused(browser.call("POST", "/auth/password", {"current_password": ADMIN_PASSWORD,
                                                                    "new_password": ADMIN_PASSWORD}),
                           400, "password_policy")
        self.assertRefused(browser.call("POST", "/auth/password", {"current_password": "wrong passphrase!",
                                                                    "new_password": CHOSEN}), 401, "invalid_credentials")
        old_cookie = browser.session_cookie
        reply = browser.call("POST", "/auth/password", {"current_password": ADMIN_PASSWORD, "new_password": CHOSEN})
        self.assertEqual(reply.status, 200, reply.body)
        self.assertNotEqual(browser.session_cookie, old_cookie)
        self.assertEqual(browser.call("GET", "/auth/session").status, 200)
        self.assertRefused(other.call("GET", "/auth/session"), 401, "session_expired")
        self.assertRefused(self.browser().login("admin", ADMIN_PASSWORD), 401, "invalid_credentials")
        self.assertEqual(self.browser().login("admin", CHOSEN).status, 200)
        stored = self.rows("SELECT password_hash, revision FROM operator_accounts WHERE operator_id = :id",
                           id=self.admin_id)[0]
        self.assertTrue(oa.verify_password(CHOSEN, stored["password_hash"]))
        self.assertEqual(stored["revision"], 2)

    # ----- expiry at the credential-change boundary ------------------------------------

    CREDENTIAL_CHANGES = {
        "reauthentication": ("/auth/reauthenticate", {"password": ADMIN_PASSWORD}),
        "password change": ("/auth/password", {"current_password": ADMIN_PASSWORD, "new_password": CHOSEN}),
    }

    def boundary_state(self) -> dict[str, Any]:
        """Accounts, sessions and audit rows, to show a refused request changed nothing."""

        return {"accounts": self.rows("SELECT * FROM operator_accounts ORDER BY operator_id"),
                "sessions": self.rows("SELECT * FROM operator_sessions ORDER BY session_id"),
                "events": self.rows("SELECT event_id, event_type FROM operator_auth_events ORDER BY event_id")}

    def expiring(self, browser: Browser, expiry: str, within: timedelta = timedelta(seconds=5)) -> None:
        """Make the browser's session reach its idle expiry, or its absolute one, ``within`` from now.

        At the absolute expiry the idle expiry is capped to it, as continuous activity leaves it.
        """

        assignments = {"idle": "idle_expires_at = :at",
                       "absolute": "idle_expires_at = :at, expires_at = :at"}[expiry]
        with self.database_engine.begin() as connection:
            at = self._clock(connection) + within
            connection.execute(text(f"UPDATE operator_sessions SET {assignments} WHERE token_digest = :d"),
                               {"at": at, "d": oa.token_digest(browser.session_cookie)})

    def while_session_row_locked(self, browser: Browser, request: Any) -> Reply:
        """Run ``request`` while another transaction holds the session row; the clock passes its expiry meanwhile.

        The lock is released only after the request is waiting for it and the
        test clock has moved 10 seconds on.
        """

        result: dict[str, Reply] = {}
        holder = self.database_engine.connect()
        try:
            transaction = holder.begin()
            holder.execute(text("SELECT 1 FROM operator_sessions WHERE token_digest = :d FOR UPDATE"),
                           {"d": oa.token_digest(browser.session_cookie)})
            thread = threading.Thread(target=lambda: result.update(reply=request()))
            thread.start()
            for _ in range(400):
                waiting = self.rows("SELECT count(*) AS n FROM pg_stat_activity WHERE datname = current_database() "
                                    "AND wait_event_type = 'Lock'")[0]["n"]
                if waiting:
                    break
                time.sleep(0.05)
            else:
                self.fail("the request never waited for the locked session row")
            self.offset += timedelta(seconds=10)
            transaction.commit()
        finally:
            holder.close()
        thread.join(60)
        return result["reply"]

    @contextmanager
    def time_passes_during_verification(self, step: timedelta = timedelta(seconds=10)) -> Iterator[None]:
        original = store_module.verify_password

        def verify(password: str, encoded: str) -> bool:
            verified = original(password, encoded)
            self.offset += step
            return verified

        with patch.object(store_module, "verify_password", verify):
            yield

    def assertExpiredCredentialChangeRefused(self, change: str, expiry: str, *, locked: bool) -> None:
        path, body = self.CREDENTIAL_CHANGES[change]
        browser = self.admin()
        self.expiring(browser, expiry)
        before = self.boundary_state()
        if locked:
            reply = self.while_session_row_locked(browser, lambda: browser.call("POST", path, body))
        else:
            with self.time_passes_during_verification():
                reply = browser.call("POST", path, body)
        self.assertRefused(reply, 401, "session_expired")
        self.assertEqual(self.boundary_state(), before)
        self.assertRefused(browser.call("GET", "/auth/session"), 401, "session_expired")
        self.assertEqual(self.browser().login("admin", ADMIN_PASSWORD).status, 200)

    def test_reauthentication_refuses_a_session_idle_expired_while_its_row_was_locked(self) -> None:
        self.assertExpiredCredentialChangeRefused("reauthentication", "idle", locked=True)

    def test_reauthentication_refuses_a_session_absolutely_expired_while_its_row_was_locked(self) -> None:
        self.assertExpiredCredentialChangeRefused("reauthentication", "absolute", locked=True)

    def test_a_password_change_refuses_a_session_idle_expired_while_its_row_was_locked(self) -> None:
        self.assertExpiredCredentialChangeRefused("password change", "idle", locked=True)

    def test_a_password_change_refuses_a_session_absolutely_expired_while_its_row_was_locked(self) -> None:
        self.assertExpiredCredentialChangeRefused("password change", "absolute", locked=True)

    def test_reauthentication_refuses_a_session_idle_expired_during_verification(self) -> None:
        self.assertExpiredCredentialChangeRefused("reauthentication", "idle", locked=False)

    def test_reauthentication_refuses_a_session_absolutely_expired_during_verification(self) -> None:
        self.assertExpiredCredentialChangeRefused("reauthentication", "absolute", locked=False)

    def test_a_password_change_refuses_a_session_idle_expired_during_verification(self) -> None:
        self.assertExpiredCredentialChangeRefused("password change", "idle", locked=False)

    def test_a_password_change_refuses_a_session_absolutely_expired_during_verification(self) -> None:
        self.assertExpiredCredentialChangeRefused("password change", "absolute", locked=False)

    def assertExpiredActivityNotExtended(self, expiry: str) -> None:
        browser = self.admin()
        self.expiring(browser, expiry)
        before = self.boundary_state()["sessions"]
        reply = self.while_session_row_locked(browser, lambda: browser.call("GET", "/auth/sessions"))
        # The request did its work while the session was current; only the extension is withheld.
        self.assertEqual(reply.status, 200, reply.body)
        self.assertEqual(self.boundary_state()["sessions"], before)
        self.assertRefused(browser.call("GET", "/auth/session"), 401, "session_expired")

    def test_activity_does_not_extend_a_session_idle_expired_while_its_row_was_locked(self) -> None:
        self.assertExpiredActivityNotExtended("idle")

    def test_activity_does_not_extend_a_session_absolutely_expired_while_its_row_was_locked(self) -> None:
        self.assertExpiredActivityNotExtended("absolute")

    def test_a_credential_change_just_inside_the_idle_expiry_succeeds_and_restarts_it(self) -> None:
        for change in self.CREDENTIAL_CHANGES:
            with self.subTest(change):
                path, body = self.CREDENTIAL_CHANGES[change]
                browser = self.admin()
                self.expiring(browser, "idle", timedelta(seconds=30))
                reply = browser.call("POST", path, body)
                self.assertEqual(reply.status, 200, reply.body)
                self.assertGreater(datetime.fromisoformat(reply.body["idle_expires_at"]),
                                   datetime.fromisoformat(reply.body["authenticated_at"]) + timedelta(minutes=29))

    def test_a_temporary_password_allows_only_the_session_password_and_logout_routes(self) -> None:
        admin = self.admin()
        operator = self.create(admin, "tess", administrator=True)
        self.assertTrue(operator["must_change_password"])
        browser = self.browser()
        view = browser.login("tess", TEMPORARY).body
        self.assertTrue(view["account"]["must_change_password"])
        self.assertEqual(browser.call("GET", "/auth/session").status, 200)
        for method, path, body in [("GET", "/auth/sessions", None), ("GET", "/admin/operators", None),
                                   ("POST", "/auth/reauthenticate", {"password": TEMPORARY})]:
            self.assertRefused(browser.call(method, path, body), 403, "password_change_required")
        self.assertEqual(browser.call("POST", "/auth/password", {"current_password": TEMPORARY,
                                                                  "new_password": CHOSEN}).status, 200)
        self.assertFalse(browser.call("GET", "/auth/session").body["account"]["must_change_password"])
        self.assertEqual(browser.call("GET", "/admin/operators").status, 200)

    def test_operators_list_and_revoke_only_their_own_sessions(self) -> None:
        admin = self.admin()
        _, viewer = self.ready_operator(admin, "vera", site="site-a")
        second = self.browser(user_agent="second-device")
        second.login("vera", CHOSEN)
        listed = viewer.call("GET", "/auth/sessions").body["items"]
        self.assertEqual(len(listed), 2)
        self.assertEqual(sorted(item["current"] for item in listed), [False, True])
        self.assertEqual(set(listed[0]), {"session_id", "current", "created_at", "last_seen_at", "expires_at",
                                          "client_address", "user_agent"})
        self.assertNotIn(viewer.session_cookie, json.dumps(listed))
        other_id = next(item["session_id"] for item in listed if not item["current"])
        admin_session = admin.call("GET", "/auth/sessions").body["items"][0]["session_id"]
        self.assertRefused(viewer.call("POST", f"/auth/sessions/{admin_session}/revoke"), 404, None)
        self.assertRefused(viewer.call("POST", "/auth/sessions/not-a-session/revoke"), 404, None)
        self.assertRefused(viewer.call("POST", f"/auth/sessions/{other_id}/revoke", csrf=False), 403, "csrf_failed")
        self.assertEqual(viewer.call("POST", f"/auth/sessions/{other_id}/revoke").status, 204)
        self.assertRefused(second.call("GET", "/auth/session"), 401, "session_expired")
        self.assertEqual(admin.call("GET", "/auth/session").status, 200)

    def test_a_session_view_lists_only_granted_sites_with_role_permissions(self) -> None:
        admin = self.admin()
        _, viewer = self.ready_operator(admin, "vera", site="site-b", role="responder")
        view = viewer.call("GET", "/auth/session").body
        self.assertFalse(view["administrator"])
        self.assertEqual(view["global_permissions"], [])
        self.assertEqual(view["sites"], [{"site_id": "site-b", "name": "Site B", "role": "responder",
                                          "permissions": oa.site_permissions("responder")}])

    def test_inventory_sites_and_counts_use_the_same_grants(self) -> None:
        admin = self.admin()
        _, viewer = self.ready_operator(admin, "site-reader", site="site-b")
        _, no_grants = self.ready_operator(admin, "no-grants")
        for principal, expected in ((admin, {"site-a", "site-b"}), (viewer, {"site-b"}), (no_grants, set())):
            with self.subTest(expected=expected):
                sites = principal.call("GET", "/sites")
                self.assertEqual(sites.status, 200, sites.body)
                self.assertEqual({row["site_id"] for row in sites.body["sites"]}, expected)
                summary = principal.call("GET", "/control-tower/summary")
                self.assertEqual(summary.status, 200, summary.body)
                self.assertEqual(summary.body["site_count"], len(expected))

    def test_inventory_reads_require_one_operator_session(self) -> None:
        browser = self.browser()
        admin = self.admin()
        for path in ("/sites", "/agents", "/control-tower/assets", "/control-tower/check-ins",
                     "/control-tower/summary", "/collectors/inventory/latest"):
            with self.subTest(path=path):
                self.assertRefused(browser.call("GET", path), 401, "authentication_required")
                self.assertRefused(admin.call("GET", path, headers={"X-OpenAssetWatch-Admin-Token": "fixture"}),
                                   400, "ambiguous_principal")

    # ----- protected reads (checkpoint 2) ----------------------------------------

    def principals(self) -> dict[str, Browser]:
        """An administrator, one viewer for each site, and an operator with no grants."""

        admin = self.admin()
        _, alice = self.ready_operator(admin, "alice", site="site-a")
        _, bob = self.ready_operator(admin, "bob", site="site-b", role="responder")
        _, carol = self.ready_operator(admin, "carol")
        return {"admin": admin, "alice": alice, "bob": bob, "carol": carol}

    VISIBLE = {"admin": {"site-a", "site-b"}, "alice": {"site-a"}, "bob": {"site-b"}, "carol": set()}

    def seed_findings(self) -> dict[str, str]:
        """One open finding in each site; returns the finding ID by site."""

        from app.finding_service import evaluate_findings
        from app.finding_store import SqlFindingStore

        now = datetime.now(timezone.utc)
        sites = [{"site_id": site, "name": site} for site in ("site-a", "site-b")]
        evaluate_findings(
            trigger_type="test", requested_by="unit-test", now=now, store=SqlFindingStore(), sites=sites,
            sensors=[], rule_ids=["unknown-asset"],
            assets=[{"asset_id": f"asset-{site[-1]}", "site_id": site, "source_agent_id": None, "mac": None,
                     "observed_at": now, "last_seen_at": now, "first_seen_at": now - timedelta(hours=1),
                     "confidence": 0.9, "metadata": {"category": "unknown"}} for site in ("site-a", "site-b")],
        )
        found = {row["site_id"]: row["finding_id"] for row in self.rows("SELECT site_id, finding_id FROM findings")}
        self.assertEqual(set(found), {"site-a", "site-b"})
        return found

    def seed_legacy_collectors(self) -> None:
        """Legacy submissions: one per site, one collector spanning a mapped and an unmapped submission."""

        with self.database_engine.begin() as connection:
            for site in ("site-a", "site-b"):
                connection.execute(text(
                    "INSERT INTO canonical_ingestion_sources (source_id, site_id, source_identity, source_type, "
                    "adapter_type, authentication_class, source_authority, trust_rank, compatibility_status, "
                    "first_seen_at, last_seen_at) VALUES (:source, :site, :site, 'legacy-collector', "
                    "'python-collector', 'legacy-shared', 'legacy-collector', 10, 'compatibility', NOW(), NOW())"),
                    {"source": "src_" + site[-1] * 32, "site": site})
            submissions = (("collector-a", "site-a"), ("collector-b", "site-b"), ("collector-mixed", "site-a"),
                           ("collector-mixed", None), ("collector-unmapped", None))
            for index, (collector, site) in enumerate(submissions):
                submission = connection.execute(text(
                    "INSERT INTO collector_inventory_submissions (collector_id, received_at, payload_json) "
                    "VALUES (:collector, NOW() - make_interval(mins => :age), CAST(:payload AS jsonb)) RETURNING id"),
                    {"collector": collector, "age": 10 - index,
                     "payload": json.dumps({"collector_id": collector})}).scalar_one()
                if site is not None:
                    collection = f"col_{index:032x}"
                    connection.execute(text(
                        "INSERT INTO canonical_inventory_collections (canonical_collection_id, site_id, source_id, "
                        "adapter_type, route_name, idempotency_key, payload_sha256, schema_version, observed_at, "
                        "ingested_at, inventory_mode, observed_asset_count, canonical_asset_count, evidence_count, "
                        "component_count) VALUES (:collection, :site, :source, 'python-collector', 'legacy', :key, "
                        ":digest, 'legacy', NOW(), NOW(), 'legacy', 0, 0, 0, 0)"),
                        {"collection": collection, "site": site, "source": "src_" + site[-1] * 32,
                         "key": collection, "digest": f"{index:064x}"})
                    connection.execute(text(
                        "INSERT INTO legacy_submission_mappings (legacy_submission_id, canonical_collection_id, "
                        "mapping_status) VALUES (:submission, :collection, 'mapped-on-ingest')"),
                        {"submission": submission, "collection": collection})
            for collector in ("collector-a", "collector-b", "collector-mixed", "collector-unmapped"):
                connection.execute(text("INSERT INTO collectors (collector_id, last_seen_at) VALUES (:c, NOW())"),
                                   {"c": collector})

    def same_refusal(self, principal: Browser, path: str, missing: str) -> None:
        """A foreign object is refused exactly like a missing one."""

        foreign, absent = principal.call("GET", path), principal.call("GET", missing)
        self.assertEqual(foreign.status, 404, foreign.body)
        self.assertEqual((foreign.status, foreign.body), (absent.status, absent.body))

    def test_finding_lists_and_details_agree_with_the_grants(self) -> None:
        findings = self.seed_findings()
        missing = "fnd_" + "0" * 32
        for name, principal in self.principals().items():
            visible = self.VISIBLE[name]
            for path in ("/findings", "/decisions/findings", "/finding-work-items", "/verification/unverified-work"):
                with self.subTest(principal=name, path=path):
                    reply = principal.call("GET", path)
                    self.assertEqual(reply.status, 200, reply.body)
                    self.assertLessEqual({item["site_id"] if "site_id" in item else item["finding"]["site_id"]
                                          for item in reply.body["items"]}, visible)
            listed = {item["site_id"] for item in principal.call("GET", "/findings").body["items"]}
            self.assertEqual(listed, visible)
            for site, finding in findings.items():
                with self.subTest(principal=name, site=site):
                    detail = principal.call("GET", f"/findings/{finding}")
                    if site in visible:
                        self.assertEqual((detail.status, detail.body["site_id"]), (200, site))
                    for suffix in ("", "/work-item", "/work-item/events", "/verification", "/verification/history"):
                        if site not in visible:
                            self.same_refusal(principal, f"/findings/{finding}{suffix}", f"/findings/{missing}{suffix}")
                    if site not in visible:
                        for prefix in ("/decisions/findings/{}", "/decisions/findings/{}/history"):
                            self.same_refusal(principal, prefix.format(finding), prefix.format(missing))

    def test_site_paths_outside_the_grants_are_refused_like_unknown_sites(self) -> None:
        self.seed_findings()
        principals = self.principals()
        alice = principals["alice"]
        for foreign, unknown in (
            ("/risk/sites/site-b", "/risk/sites/nowhere"),
            ("/risk/assets/asset-b?site_id=site-b", "/risk/assets/asset-b?site_id=nowhere"),
            ("/sites/site-b/assets/asset-b/importance", "/sites/nowhere/assets/asset-b/importance"),
            ("/sites/site-b/assets/asset-b/importance/history", "/sites/nowhere/assets/asset-b/importance/history"),
            ("/admin/sites/site-b/external-scopes/scp_" + "1" * 32 + "/history",
             "/admin/sites/nowhere/external-scopes/scp_" + "1" * 32 + "/history"),
            ("/admin/sites/site-b/service-exposure?asset_id=asset-b&protocol=tcp&port=443",
             "/admin/sites/nowhere/service-exposure?asset_id=asset-b&protocol=tcp&port=443"),
        ):
            with self.subTest(path=foreign):
                self.same_refusal(alice, foreign, unknown)
        self.assertEqual(alice.call("GET", "/risk/sites/site-a").status, 200)
        self.assertEqual(principals["admin"].call("GET", "/risk/sites/site-b").status, 200)
        scopes = alice.call("GET", "/admin/external-scopes?site_id=site-b")
        self.assertEqual((scopes.status, scopes.body["items"]), (200, []))

    def test_risk_summary_and_metrics_count_only_granted_sites(self) -> None:
        self.seed_findings()
        principals = self.principals()
        for name, principal in principals.items():
            with self.subTest(principal=name):
                summary = principal.call("GET", "/risk/summary")
                self.assertEqual(summary.status, 200, summary.body)
                self.assertEqual({row["site_id"] for row in summary.body["sites"]}, self.VISIBLE[name])
                self.assertLessEqual({row["site_id"] for row in summary.body["assets"]}, self.VISIBLE[name])
                self.assertEqual(sum(summary.body["active_findings_by_severity"].values()), len(self.VISIBLE[name]))
        catalog = principals["admin"].call("GET", "/metrics/catalog")
        self.assertEqual(catalog.status, 200, catalog.body)
        metric = catalog.body["metrics"][0]["metric_id"]
        alice = principals["alice"]
        self.assertEqual(alice.call("GET", f"/metrics/{metric}?site_id=site-a").status, 200)
        self.same_refusal(alice, f"/metrics/{metric}?site_id=site-b", f"/metrics/{metric}?site_id=nowhere")
        unnamed = alice.call("GET", f"/metrics/{metric}")
        self.assertEqual((unnamed.status, unnamed.body), (400, {"detail": "site_id is required"}))
        self.assertEqual(principals["admin"].call("GET", f"/metrics/{metric}").status, 200)

    def test_legacy_collectors_and_the_latest_submission_follow_ingest_mappings(self) -> None:
        self.seed_legacy_collectors()
        expected = {"admin": {"collector-a", "collector-b", "collector-mixed", "collector-unmapped"},
                    "alice": {"collector-a"}, "bob": {"collector-b"}, "carol": set()}
        latest = {"admin": "collector-unmapped", "alice": "collector-mixed", "bob": "collector-b"}
        for name, principal in self.principals().items():
            with self.subTest(principal=name):
                collectors = principal.call("GET", "/collectors")
                self.assertEqual(collectors.status, 200, collectors.body)
                self.assertEqual({row["collector_id"] for row in collectors.body["collectors"]}, expected[name])
                assets = principal.call("GET", "/assets")
                self.assertEqual(assets.status, 200, assets.body)
                if name != "admin":
                    self.assertEqual(assets.body, {"assets": []})
                submission = principal.call("GET", "/collectors/inventory/latest")
                if name in latest:
                    self.assertEqual(submission.status, 200, submission.body)
                    self.assertEqual(submission.body["collector_id"], latest[name])
                else:
                    self.assertEqual(submission.status, 404, submission.body)

    def test_a_revoked_grant_hides_site_reads_within_the_same_session(self) -> None:
        findings = self.seed_findings()
        admin = self.admin()
        summary, alice = self.ready_operator(admin, "alice", site="site-a")
        self.assertEqual(alice.call("GET", f"/findings/{findings['site-a']}").status, 200)
        revoked = admin.call("POST", f"/admin/operators/{summary['operator_id']}/site-grants/site-a/revoke",
                             {"expected_revision": summary["revision"]})
        self.assertEqual(revoked.status, 200, revoked.body)
        self.assertEqual(alice.call("GET", "/findings").body["items"], [])
        self.same_refusal(alice, f"/findings/{findings['site-a']}", "/findings/fnd_" + "0" * 32)
        self.assertEqual(alice.call("GET", "/auth/session").status, 200)

    def test_held_and_administrator_reads_with_real_sessions(self) -> None:
        # The identity modules bind the engine at import, like their own gated suites patch them.
        for module in ("app.endpoint_agent_identity", "app.sensor_identity"):
            for patcher in (patch(f"{module}.get_engine", return_value=self.database_engine),
                            patch(f"{module}.ensure_database_schema")):
                patcher.start()
                self.addCleanup(patcher.stop)
        principals = self.principals()
        for path in ("/kev/status", "/classifications", "/temporal/metrics", "/ai/status", "/hub/sensors"):
            for name in ("admin", "alice"):
                with self.subTest(path=path, principal=name):
                    self.assertRefused(principals[name].call("GET", path), 403, "permission_denied")
        for path in ("/admin/policies", "/admin/policy-assignments", "/admin/agents", "/admin/sensors",
                     "/admin/agent-enrollments", "/admin/sensor-enrollments", "/admin/agent-identity/audit",
                     "/admin/sensor-identity/audit"):
            with self.subTest(path=path):
                self.assertEqual(principals["admin"].call("GET", path).status, 200)
                for name in ("alice", "bob", "carol"):
                    self.assertRefused(principals[name].call("GET", path), 403, "permission_denied")

    def test_the_administrative_token_reads_nothing_and_still_authorizes_its_writes(self) -> None:
        token = "fixture-administrative-token-value"
        anonymous = self.browser()
        with patch.dict(os.environ, {"OPENASSETWATCH_ADMIN_TOKEN": token}):
            for path in ("/findings", "/sites", "/admin/policies", "/kev/status", "/collectors"):
                with self.subTest(path=path):
                    self.assertRefused(anonymous.call("GET", path, headers={"X-OpenAssetWatch-Admin-Token": token}),
                                       401, "authentication_required")
            evaluated = anonymous.call("POST", "/admin/findings/evaluate", {"site_id": "site-a"},
                                       headers={"X-OpenAssetWatch-Admin-Token": token})
            self.assertEqual(evaluated.status, 200, evaluated.body)

    def protected_reads(self) -> list[tuple[str, str]]:
        """Every protected read as (kind, request path), with inputs that pass validation."""

        from tests import test_protected_reads as reads

        routes = reads.get_routes()
        kinds = ([("site", path) for path in reads.SITE_SCOPED] + [("administrator", path) for path in reads.ADMINISTRATOR]
                 + [("held", path) for path in reads.HELD] + [("site", path) for path in reads.DELEGATING])
        return [(kind, reads.url(routes[path]).removeprefix("/api/v1")) for kind, path in sorted(kinds)]

    def sweep(self, principal: Browser, status: int, code: str, *,
              headers: dict[str, str] | None = None) -> None:
        for kind, path in self.protected_reads():
            with self.subTest(path=path, kind=kind, code=code):
                self.assertRefused(principal.call("GET", path, headers=headers), status, code)

    def test_every_protected_read_refuses_ended_and_unfinished_sessions(self) -> None:
        admin = self.admin()
        summary, revoked = self.ready_operator(admin, "revoked-reader", site="site-a")
        self.assertEqual(admin.call("POST", f"/admin/operators/{summary['operator_id']}/sessions/revoke",
                                    {"reason": "test"}).status, 204)
        self.sweep(revoked, 401, "session_expired")
        for administrator in (False, True):
            name = "temporary-admin" if administrator else "temporary-reader"
            self.create(admin, name, administrator=administrator)
            temporary = self.browser()
            self.assertEqual(temporary.login(name, TEMPORARY).status, 200)
            self.sweep(temporary, 403, "password_change_required")
        expired = self.admin()
        self.offset = timedelta(minutes=30, seconds=1)
        self.sweep(expired, 401, "session_expired")

    def test_every_protected_read_refuses_machine_credentials_and_mixed_principals(self) -> None:
        from app.endpoint_agent_identity import create_agent_enrollment, exchange_agent_enrollment

        for patcher in (patch("app.endpoint_agent_identity.get_engine", return_value=self.database_engine),
                        patch("app.endpoint_agent_identity.ensure_database_schema")):
            patcher.start()
            self.addCleanup(patcher.stop)
        enrollment = create_agent_enrollment(site_id="site-a", requested_deployment_id="deployment-a",
                                             requested_display_name="Fixture Agent",
                                             requested_agent_type="endpoint-agent", expires_in_minutes=60,
                                             actor="api-admin-token")
        issued = exchange_agent_enrollment(enrollment_token=enrollment["enrollment_token"],
                                           installation_id="deployment-a", display_name="Fixture Agent",
                                           agent_version="0.1.0", platform="linux", architecture="amd64",
                                           agent_type="endpoint-agent")
        token, collector = "fixture-administrative-token-value", "fixture-collector-token-value"
        anonymous, admin = self.browser(), self.admin()
        # A real endpoint-agent credential for site-a and the configured collector token, without a session.
        machine = {"X-OpenAssetWatch-Agent-Credential": issued["agent_credential"],
                   "X-OpenAssetWatch-Collector-Token": collector}
        with patch.dict(os.environ, {"OPENASSETWATCH_ADMIN_TOKEN": token, "OPENASSETWATCH_COLLECTOR_TOKEN": collector}):
            self.sweep(anonymous, 401, "authentication_required")
            self.sweep(anonymous, 401, "authentication_required", headers=machine)
            self.sweep(anonymous, 401, "authentication_required", headers={"X-OpenAssetWatch-Admin-Token": token})
            self.sweep(admin, 400, "ambiguous_principal", headers={"X-OpenAssetWatch-Admin-Token": token})

    def test_every_protected_read_answers_a_valid_administrator_session(self) -> None:
        for module in ("app.endpoint_agent_identity", "app.sensor_identity"):
            for patcher in (patch(f"{module}.get_engine", return_value=self.database_engine),
                            patch(f"{module}.ensure_database_schema")):
                patcher.start()
                self.addCleanup(patcher.stop)
        admin = self.admin()
        refusals = {"authentication_required", "session_expired", "ambiguous_principal", "password_change_required"}
        for kind, path in self.protected_reads():
            with self.subTest(path=path, kind=kind):
                reply = admin.call("GET", path)
                if kind == "held":
                    self.assertRefused(reply, 403, "permission_denied")
                else:
                    # Valid sample inputs name objects that may not exist: 200, or the route's own 404.
                    self.assertIn(reply.status, (200, 404), reply.body)
                    self.assertNotIn(reply.code, refusals | {"permission_denied"})

    def test_logins_beyond_twenty_sessions_end_the_oldest(self) -> None:
        browsers = [self.admin() for _ in range(21)]
        self.assertRefused(browsers[0].call("GET", "/auth/session"), 401, "session_expired")
        self.assertEqual(browsers[1].call("GET", "/auth/session").status, 200)
        self.assertEqual(len(self.rows("SELECT * FROM operator_sessions WHERE revoked_at IS NULL")), 20)

    # ----- access administration -------------------------------------------------

    def test_administration_needs_operators_manage(self) -> None:
        admin = self.admin()
        summary, viewer = self.ready_operator(admin, "vera", site="site-a", role="reviewer")
        self.assertRefused(viewer.call("GET", "/admin/operators"), 403, "permission_denied")
        self.assertRefused(viewer.call("GET", f"/admin/operators/{summary['operator_id']}"), 403, "permission_denied")
        self.assertRefused(viewer.call("GET", "/admin/operator-audit"), 403, "permission_denied")
        self.assertRefused(viewer.call("POST", "/admin/operators", {"username": "eve", "display_name": "Eve",
                                                                    "temporary_password": TEMPORARY,
                                                                    "administrator": True}), 403, "permission_denied")
        self.assertEqual(self.rows("SELECT count(*) AS n FROM operator_accounts WHERE username = 'eve'"), [{"n": 0}])
        refused = self.events("operator-change-refused")
        self.assertEqual([(row["operator_id"], row["outcome"]) for row in refused],
                         [(summary["operator_id"], "refused")])

    def test_administrative_changes_need_authentication_within_five_minutes(self) -> None:
        admin = self.admin()
        self.offset = timedelta(minutes=5, seconds=1)
        body = {"username": "olga", "display_name": "Olga", "temporary_password": TEMPORARY, "administrator": False}
        self.assertRefused(admin.call("POST", "/admin/operators", body), 403, "recent_authentication_required")
        self.assertEqual(admin.call("GET", "/admin/operators").status, 200)
        self.assertEqual(admin.call("POST", "/auth/reauthenticate", {"password": ADMIN_PASSWORD}).status, 200)
        self.assertEqual(admin.call("POST", "/admin/operators", body).status, 201)

    def test_administrative_posts_need_origin_and_csrf(self) -> None:
        admin = self.admin()
        body = {"username": "olga", "display_name": "Olga", "temporary_password": TEMPORARY, "administrator": False}
        self.assertRefused(admin.call("POST", "/admin/operators", body, csrf=False), 403, "csrf_failed")
        self.assertRefused(admin.call("POST", "/admin/operators", body, origin=False), 403, "csrf_failed")

    def test_creating_operators_validates_and_refuses_duplicates(self) -> None:
        admin = self.admin()
        created = self.create(admin, "Olga.Ops")
        self.assertEqual(created["username"], "olga.ops")
        self.assertRegex(created["operator_id"], r"^opr_[0-9a-f]{32}$")
        self.assertEqual((created["status"], created["administrator"], created["must_change_password"],
                          created["sites"], created["revision"], created["last_login_at"]),
                         ("active", False, True, [], 1, None))
        self.assertNotIn("password", json.dumps(created).replace("must_change_password", ""))
        duplicate = admin.call("POST", "/admin/operators", {"username": "OLGA.OPS", "display_name": "Other",
                                                            "temporary_password": TEMPORARY, "administrator": False})
        self.assertRefused(duplicate, 409, "username_unavailable")
        short = admin.call("POST", "/admin/operators", {"username": "pat", "display_name": "Pat",
                                                        "temporary_password": "short", "administrator": False})
        self.assertRefused(short, 400, "password_policy")
        bad_name = admin.call("POST", "/admin/operators", {"username": "x", "display_name": "X",
                                                           "temporary_password": TEMPORARY, "administrator": False})
        self.assertEqual(bad_name.status, 400)
        extra = admin.call("POST", "/admin/operators", {"username": "pat", "display_name": "Pat", "role": "admin",
                                                        "temporary_password": TEMPORARY, "administrator": False})
        self.assertEqual(extra.status, 422)

    def test_listing_operators_pages_and_filters(self) -> None:
        admin = self.admin()
        for name in ("bob", "cara", "dan"):
            self.create(admin, name)
        dan = admin.call("GET", "/admin/operators?limit=1&offset=3").body
        self.assertEqual((dan["total"], dan["limit"], dan["offset"], [item["username"] for item in dan["items"]]),
                         (4, 1, 3, ["dan"]))
        target = admin.call("GET", "/admin/operators?limit=1&offset=1").body["items"][0]
        admin.call("POST", f"/admin/operators/{target['operator_id']}/disable",
                   {"expected_revision": target["revision"], "reason": "test"})
        disabled = admin.call("GET", "/admin/operators?status=disabled").body
        self.assertEqual([item["username"] for item in disabled["items"]], ["bob"])
        self.assertEqual(admin.call("GET", "/admin/operators?limit=0").status, 422)
        self.assertRefused(admin.call("GET", "/admin/operators/opr_" + "0" * 32), 404, None)
        self.assertRefused(admin.call("GET", "/admin/operators/not-an-operator"), 404, None)

    def test_disabling_ends_sessions_at_once_and_enabling_restores_login(self) -> None:
        admin = self.admin()
        summary, viewer = self.ready_operator(admin, "vera", site="site-a")
        disabled = admin.call("POST", f"/admin/operators/{summary['operator_id']}/disable",
                              {"expected_revision": summary["revision"], "reason": "on leave"})
        self.assertEqual((disabled.status, disabled.body["status"]), (200, "disabled"))
        self.assertEqual(disabled.body["revision"], summary["revision"] + 1)
        self.assertRefused(viewer.call("GET", "/auth/session"), 401, "session_expired")
        self.assertRefused(self.browser().login("vera", CHOSEN), 401, "invalid_credentials")
        stale = admin.call("POST", f"/admin/operators/{summary['operator_id']}/enable",
                           {"expected_revision": summary["revision"], "reason": "back"})
        self.assertRefused(stale, 409, "revision_conflict")
        enabled = admin.call("POST", f"/admin/operators/{summary['operator_id']}/enable",
                             {"expected_revision": disabled.body["revision"], "reason": "back"})
        self.assertEqual(enabled.body["status"], "active")
        # Enabling does not bring back the sessions that disabling ended.
        self.assertRefused(viewer.call("GET", "/auth/session"), 401, "session_expired")
        self.assertEqual(self.rows("SELECT revocation_reason FROM operator_sessions WHERE operator_id = :id",
                                   id=summary["operator_id"]), [{"revocation_reason": "operator-disabled"}])
        self.assertEqual(self.browser().login("vera", CHOSEN).status, 200)
        self.assertEqual([row["reason"] for row in self.events("operator-disabled")], ["on leave"])
        self.assertEqual(len(self.events("operator-enabled")), 1)

    def test_the_last_active_administrator_cannot_be_disabled_or_demoted(self) -> None:
        admin = self.admin()
        me = admin.call("GET", f"/admin/operators/{self.admin_id}").body
        self.assertRefused(admin.call("POST", f"/admin/operators/{self.admin_id}/disable",
                                      {"expected_revision": me["revision"], "reason": "x"}), 409, "last_administrator")
        self.assertRefused(admin.call("POST", f"/admin/operators/{self.admin_id}/administrator",
                                      {"expected_revision": me["revision"], "administrator": False}),
                           409, "last_administrator")
        second, _ = self.ready_operator(admin, "ada", administrator=True)
        demoted = admin.call("POST", f"/admin/operators/{self.admin_id}/administrator",
                             {"expected_revision": me["revision"], "administrator": False})
        self.assertEqual((demoted.status, demoted.body["administrator"]), (200, False))
        # Losing the administrator flag takes effect on the next request.
        self.assertRefused(admin.call("GET", "/admin/operators"), 403, "permission_denied")
        self.assertEqual(admin.call("GET", "/auth/session").body["global_permissions"], [])

    def test_concurrent_disables_of_the_last_two_administrators_leave_one(self) -> None:
        admin = self.admin()
        second, ada = self.ready_operator(admin, "ada", administrator=True)
        ada.call("POST", "/auth/reauthenticate", {"password": CHOSEN})
        me = admin.call("GET", f"/admin/operators/{self.admin_id}").body
        results: dict[str, Reply] = {}
        barrier = threading.Barrier(2)

        def disable(name: str, browser: Browser, target: dict[str, Any]) -> None:
            barrier.wait()
            results[name] = browser.call("POST", f"/admin/operators/{target['operator_id']}/disable",
                                         {"expected_revision": target["revision"], "reason": "race"})

        threads = [threading.Thread(target=disable, args=("admin", admin, second)),
                   threading.Thread(target=disable, args=("ada", ada, me))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        statuses = sorted(reply.status for reply in results.values())
        self.assertEqual(statuses[0], 200, {name: reply.body for name, reply in results.items()})
        self.assertIn(statuses[1], {403, 409})
        active = self.rows("SELECT count(*) AS n FROM operator_accounts WHERE status = 'active' AND administrator")
        self.assertEqual(active, [{"n": 1}])

    def test_a_password_reset_ends_sessions_and_requires_a_new_password(self) -> None:
        admin = self.admin()
        summary, viewer = self.ready_operator(admin, "vera")
        self.assertRefused(admin.call("POST", f"/admin/operators/{summary['operator_id']}/password-reset",
                                      {"expected_revision": summary["revision"], "temporary_password": "short"}),
                           400, "password_policy")
        reset = admin.call("POST", f"/admin/operators/{summary['operator_id']}/password-reset",
                           {"expected_revision": summary["revision"], "temporary_password": "another temporary 2"})
        self.assertEqual((reset.status, reset.body["must_change_password"]), (200, True))
        self.assertRefused(viewer.call("GET", "/auth/session"), 401, "session_expired")
        self.assertRefused(self.browser().login("vera", CHOSEN), 401, "invalid_credentials")
        fresh = self.browser()
        self.assertTrue(fresh.login("vera", "another temporary 2").body["account"]["must_change_password"])

    def test_site_grants_are_added_changed_and_revoked_with_revisions(self) -> None:
        admin = self.admin()
        summary = self.create(admin, "vera")
        path = f"/admin/operators/{summary['operator_id']}/site-grants"
        granted = admin.call("POST", path, {"expected_revision": 1, "site_id": "site-a", "role": "viewer"}).body
        self.assertEqual((granted["sites"], granted["revision"]), ([{"site_id": "site-a", "role": "viewer"}], 2))
        changed = admin.call("POST", path, {"expected_revision": 2, "site_id": "site-a", "role": "reviewer"}).body
        self.assertEqual(changed["sites"], [{"site_id": "site-a", "role": "reviewer"}])
        self.assertRefused(admin.call("POST", path, {"expected_revision": 2, "site_id": "site-b", "role": "viewer"}),
                           409, "revision_conflict")
        self.assertRefused(admin.call("POST", path, {"expected_revision": 3, "site_id": "nowhere", "role": "viewer"}),
                           404, None)
        self.assertEqual(admin.call("POST", path, {"expected_revision": 3, "site_id": "site-a",
                                                   "role": "administrator"}).status, 422)
        revoked = admin.call("POST", f"{path}/site-a/revoke", {"expected_revision": 3}).body
        self.assertEqual((revoked["sites"], revoked["revision"]), ([], 4))
        self.assertRefused(admin.call("POST", f"{path}/site-a/revoke", {"expected_revision": 4}), 404, None)
        self.assertEqual([row["site_id"] for row in self.events("site-grant-set")], ["site-a", "site-a"])
        self.assertEqual(len(self.events("site-grant-revoked")), 1)

    def test_an_administrator_can_end_all_of_an_operators_sessions(self) -> None:
        admin = self.admin()
        summary, viewer = self.ready_operator(admin, "vera")
        self.assertEqual(admin.call("POST", f"/admin/operators/{summary['operator_id']}/sessions/revoke",
                                    {"reason": "lost laptop"}).status, 204)
        self.assertRefused(viewer.call("GET", "/auth/session"), 401, "session_expired")
        self.assertRefused(admin.call("POST", f"/admin/operators/opr_{'0' * 32}/sessions/revoke",
                                      {"reason": "x"}), 404, None)
        self.assertEqual([row["reason"] for row in self.events("sessions-revoked")], ["lost laptop"])

    def test_the_audit_lists_events_newest_first_and_filters_by_operator(self) -> None:
        admin = self.admin()
        summary, _ = self.ready_operator(admin, "vera", site="site-a")
        self.browser().login("vera", "wrong passphrase!")
        page = admin.call("GET", "/admin/operator-audit?limit=200").body
        ids = [item["event_id"] for item in page["items"]]
        self.assertEqual(ids, sorted(ids, reverse=True))
        self.assertEqual(page["total"], len(page["items"]))
        self.assertEqual(set(page["items"][0]), {"event_id", "occurred_at", "event_type", "operator_id",
                                                 "subject_operator_id", "site_id", "client_address", "outcome"})
        types = [item["event_type"] for item in reversed(page["items"])]
        self.assertEqual(types[:2], ["administrator-bootstrapped", "login-succeeded"])
        for expected in ("operator-created", "site-grant-set", "password-changed", "login-failed"):
            self.assertIn(expected, types)
        filtered = admin.call("GET", f"/admin/operator-audit?operator_id={summary['operator_id']}").body
        self.assertTrue(filtered["items"])
        self.assertTrue(all(summary["operator_id"] in (item["operator_id"], item["subject_operator_id"])
                            for item in filtered["items"]))
        self.assertEqual(admin.call("GET", "/admin/operator-audit?operator_id=bad").status, 422)
        self.assertNotIn(ADMIN_PASSWORD, json.dumps(page))

    def test_audit_events_are_append_only(self) -> None:
        self.admin()
        for statement in ("UPDATE operator_auth_events SET outcome = 'refused'", "DELETE FROM operator_auth_events",
                          "TRUNCATE operator_auth_events"):
            with self.assertRaises(DBAPIError):
                with self.database_engine.begin() as connection:
                    connection.execute(text(statement))
        self.assertEqual(len(self.rows("SELECT * FROM operator_auth_events")), 2)

    # ----- bootstrap ---------------------------------------------------------------

    def test_bootstrap_refuses_once_an_active_administrator_exists(self) -> None:
        import io

        code = bootstrap_main(["--username", "second", "--display-name", "Second"],
                              stdin=io.StringIO("another long passphrase\n"), store=self.store)
        self.assertEqual(code, 1)
        self.assertEqual(self.rows("SELECT count(*) AS n FROM operator_accounts"), [{"n": 1}])
        self.assertEqual(bootstrap_main(["--username", "x", "--display-name", "X"],
                                        stdin=io.StringIO("another long passphrase\n"), store=self.store), 2)
        self.assertEqual(bootstrap_main(["--username", "third", "--display-name", "Third"],
                                        stdin=io.StringIO("short\n"), store=self.store), 2)


if __name__ == "__main__":
    unittest.main()
