"""Gated PostgreSQL tests for operator access (checkpoint 1).

Each test creates and drops its own randomly named database, applies the
packaged migrations, and calls the real application over HTTP on a loopback
port. Cookies are handled here, not by a client library, so the exact
``Set-Cookie`` attributes the backend sends are asserted and only cookies the
test chooses are sent back.
"""

from __future__ import annotations

import hashlib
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

    def setUp(self, *, synthetic_recovery: bool = False) -> None:
        parsed = make_url(os.environ["DATABASE_URL"])
        self.database_name = f"openassetwatch_operator_test_{uuid4().hex[:16]}"
        self.assertRegex(self.database_name, DATABASE_NAME)
        self.admin_engine = create_engine(parsed.set(database="postgres"), isolation_level="AUTOCOMMIT",
                                          poolclass=NullPool)
        with self.admin_engine.connect() as connection:
            connection.exec_driver_sql(f'CREATE DATABASE "{self.database_name}"')
            # Derived suites (especially vendor-history refusal tests) default to undeclared.
            if type(self) is OperatorAccessPostgresTests or synthetic_recovery:
                # Only this fixture owns this newly created database.
                connection.exec_driver_sql(
                    f"ALTER DATABASE \"{self.database_name}\" SET openassetwatch.isolation = 'isolated-laboratory'"
                )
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

        # Both request modules import get_engine by name. Rebind these aliases on
        # every fixture, including when a previous test imported the application.
        for target in ("app.main.get_engine", "app.sbom_history.get_engine"):
            patcher = patch(target, return_value=self.database_engine)
            patcher.start()
            self.patchers.append(patcher)

        self.server = LiveServer(app).__enter__()

    def _clock(self, connection: Any) -> datetime:
        return database_clock(connection) + self.offset

    def test_held_connection_cannot_restore_revoked_isolation(self):
        from app.advisory_store import laboratory_declared, laboratory_write_refused

        with self.database_engine.connect() as held:
            self.assertTrue(laboratory_declared(held))
            held.commit()
            with self.admin_engine.connect() as admin:
                admin.exec_driver_sql(f'ALTER DATABASE "{self.database_name}" RESET openassetwatch.isolation')
            self.assertEqual(held.exec_driver_sql(
                "SELECT current_setting('openassetwatch.isolation', true)").scalar_one(), "isolated-laboratory")
            self.assertFalse(laboratory_declared(held))
            self.assertTrue(laboratory_write_refused(held))
        with self.database_engine.begin() as fresh:
            fresh.exec_driver_sql("SET LOCAL openassetwatch.isolation = 'isolated-laboratory'")
            self.assertFalse(laboratory_declared(fresh))
            self.assertTrue(laboratory_write_refused(fresh))

    def test_fixture_declares_only_its_created_database(self) -> None:
        from app.advisory_store import laboratory_declared

        with self.database_engine.connect() as connection:
            self.assertEqual(connection.exec_driver_sql("SELECT current_database()").scalar_one(), self.database_name)
            self.assertTrue(laboratory_declared(connection))
        with self.admin_engine.connect() as connection:
            self.assertFalse(laboratory_declared(connection))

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

    def test_scoped_work_updates_require_session_revision_and_evidence(self):
        ids = self.seed_findings()
        users = self.principals()
        writer = users["bob"]
        path = "/sites/site-b/findings/" + ids["site-b"] + "/work-item"
        own = "/sites/site-a/findings/" + ids["site-a"] + "/work-item"
        self.assertEqual(self.browser().call("POST", path, {}).status, 401)
        self.assertEqual(users["alice"].call("POST", own, {}).status, 403)
        self.assertEqual(writer.call("POST", own, {}).status, 404)
        self.assertEqual(writer.call("POST", path.replace(ids["site-b"], ids["site-a"]), {}).status, 404)
        self.assertEqual(writer.call("POST", path, {}, csrf=False).status, 403)
        self.assertEqual(writer.call("POST", path, {}, origin=False).status, 403)
        self.assertEqual(writer.call("POST", path, {"actor":"admin"}).status, 422)
        created = writer.call("POST", path, {})
        self.assertEqual(created.status, 201, created.body)
        principal = self.rows("SELECT operator_id FROM operator_accounts WHERE username='bob'")[0]["operator_id"]
        self.assertEqual(created.body["created_principal"], principal)
        self.assertEqual(writer.call("POST", path, {}).status, 409)
        owner = {"owner_kind":"team", "owner_label":"Operations", "expected_revision":1}
        self.assertEqual(writer.call("POST", path+"/owner", owner).status, 200)
        self.assertEqual(writer.call("POST", path+"/owner", owner).status, 409)
        for rev, status in [(2, "in_progress"), (3, "done")]:
            reply = writer.call("POST", path+"/status", {"status":status,"expected_revision":rev})
            self.assertEqual(reply.status, 200, reply.body)
        events = self.rows("SELECT principal,revision FROM finding_work_events WHERE finding_id=:f ORDER BY revision",
                           f=ids["site-b"])
        self.assertEqual([(e["principal"], e["revision"]) for e in events], [(principal,n) for n in range(1,5)])
        check = writer.call("GET", "/findings/"+ids["site-b"]+"/verification")
        self.assertEqual(check.status, 200)
        self.assertFalse(check.body["verified"])
        self.assertEqual(check.body["finding_status"], "active")

    def test_connector_scope_replay_and_revocation(self):
        from app.connector_contracts import ConnectorScope
        from app.connector_store import issue, revoke

        scope = ConnectorScope(site_id="site-a", connector_id="alpha", tool="zap")
        with self.database_engine.begin() as conn:
            material = issue(conn, scope, lifetime=timedelta(minutes=5))
        payload = dict(scope.model_dump(), receipt_id="a"*64, subject_sha256="b"*64,
                       artifact_sha256="c"*64, observed_at="2025-01-01T00:00:00Z", rule="10038")
        def post(body, token=material.raw):
            return self.browser().call("POST", "/connectors/evidence", body,
                                       headers={"X-OpenAssetWatch-Connector-Token":token})
        mixed = self.browser().call("POST", "/connectors/evidence", payload, headers={
            "X-OpenAssetWatch-Connector-Token": material.raw, "X-OpenAssetWatch-Agent-Credential": "mixed"})
        self.assertEqual(mixed.status, 401)
        self.assertEqual(post(payload, "invalid").status, 401)
        for key,value in [("site_id","site-b"),("connector_id","other")]:
            self.assertEqual(post(dict(payload, **{key:value})).status, 401)
        self.assertEqual(post(dict(payload,tool="nuclei",count=1)).status, 401)
        self.assertEqual(post(dict(payload,component_inventory_complete=True)).status, 422)
        self.assertTrue(post(payload).body["stored"])
        self.assertFalse(post(payload).body["stored"])
        self.assertEqual(post(dict(payload,rule="10020")).status, 409)
        with self.database_engine.begin() as conn:
            self.assertTrue(revoke(conn, scope, material.lookup_id))
        self.assertEqual(post(payload).status, 401)
        self.assertEqual(len(self.rows("SELECT receipt_id FROM connector_evidence")), 1)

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
        self.assertEqual((unnamed.status, unnamed.body, unnamed.header("Cache-Control")),
                         (400, {"detail": "site_id is required"}, "no-store"))
        self.assertEqual(principals["admin"].call("GET", f"/metrics/{metric}").status, 200)

    def test_legacy_collector_reads_withhold_unverified_site_claims(self) -> None:
        """E11 and E12: a legacy collector's site is its own claim, so site readers see none of it.

        Submissions and check-ins go through the real collector routes with the
        configured collector token. Their site comes from the reporter's
        deployment claim, check-ins update one global row, and a GUID can move
        to a new collector ID. None of that is a verified site binding.
        """

        principals = self.principals()
        readers = {name: principal for name, principal in principals.items() if name != "admin"}
        collector_token = "fixture-collector-token-value"
        machine = self.browser(origin=None)

        def send(path: str, body: dict[str, Any]) -> None:
            reply = machine.call("POST", path, body, csrf=None, headers={"X-OpenAssetWatch-Collector-Token": collector_token})
            self.assertEqual(reply.status, 200, reply.body)

        def inventory(guid: str, collector_id: str, site: str, name: str) -> dict[str, Any]:
            return {"schema_version": "1.0", "collector_guid": guid, "collector_id": collector_id,
                    "collector_name": name, "collector_version": "0.1.0", "mode": "passive",
                    "collected_at": datetime.now(timezone.utc).isoformat(),
                    "deployment": {"site_id": site, "deployment_id": site}, "labels": {"claimed": site},
                    "supported_capabilities": ["device_inventory"], "enabled_capabilities": ["device_inventory"],
                    "device": {"hostname": f"{collector_id}.example.test"}}

        def check_in(guid: str, collector_id: str, site: str) -> dict[str, Any]:
            return {"collector_guid": guid, "collector_id": collector_id, "collector_name": f"Renamed {collector_id}",
                    "hostname": f"{collector_id}.example.test", "collector_version": "0.2.0", "mode": "passive",
                    "deployment": {"site_id": site, "deployment_id": site}, "labels": {"claimed": site},
                    "supported_capabilities": ["device_inventory", "network_observation"]}

        def assert_readers_see_nothing() -> None:
            for name, principal in readers.items():
                with self.subTest(principal=name):
                    collectors = principal.call("GET", "/collectors")
                    self.assertEqual((collectors.status, collectors.body), (200, {"collectors": []}))
                    latest = principal.call("GET", "/collectors/inventory/latest")
                    self.assertEqual((latest.status, latest.body), (404, {"detail": "no inventory submissions found"}))

        guid = "11111111-1111-4111-8111-111111111111"
        with patch.dict(os.environ, {"OPENASSETWATCH_COLLECTOR_TOKEN": collector_token}):
            assert_readers_see_nothing()
            send("/collectors/inventory", inventory(guid, "collector-a", "site-a", "Collector A"))
            # The claim became an ingest mapping to site-a, which is still not proof.
            self.assertEqual(self.rows(
                "SELECT m.mapping_status, c.site_id, src.authentication_class FROM legacy_submission_mappings m "
                "JOIN canonical_inventory_collections c USING (canonical_collection_id) "
                "JOIN canonical_ingestion_sources src ON src.source_id = c.source_id"),
                [{"mapping_status": "mapped-on-ingest", "site_id": "site-a", "authentication_class": "legacy-shared"}])
            assert_readers_see_nothing()
            # A check-in changes the same global row with no site provenance.
            send("/collectors/checkin", check_in(guid, "collector-a", "site-b"))
            assert_readers_see_nothing()
            # The GUID moves to a new collector ID, keeping the row's earlier fields.
            send("/collectors/checkin", check_in(guid, "collector-renamed", "site-a"))
            assert_readers_see_nothing()
            # A newer observation claiming the other site.
            send("/collectors/inventory", inventory("22222222-2222-4222-8222-222222222222", "collector-b", "site-b",
                                                    "Collector B"))
            assert_readers_see_nothing()

        admin = principals["admin"]
        collectors = admin.call("GET", "/collectors")
        self.assertEqual(collectors.status, 200, collectors.body)
        self.assertEqual([row["collector_id"] for row in collectors.body["collectors"]],
                         ["collector-b", "collector-renamed"])
        latest = admin.call("GET", "/collectors/inventory/latest")
        self.assertEqual((latest.status, latest.body["collector_id"]), (200, "collector-b"))
        self.assertEqual(admin.call("GET", "/assets").status, 200)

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

    def test_deployment_advisor_policy(self):
        path = "/auth/advisor-configuration"
        admin = self.admin()
        _, responder = self.ready_operator(admin, "operator", site="site-a", role="responder")
        policy = {"provider": "demo", "model": None, "revision": 1}
        self.assertEqual(admin.call("GET", path).body, policy)
        for principal, status in ((self.browser(), 401), (responder, 403)):
            self.assertEqual(principal.call("GET", path).status, status)
            self.assertEqual(principal.call("POST", path, policy).status, status)
        self.assertEqual(admin.call("POST", path, policy, csrf=False).status, 403)
        self.assertEqual(admin.call("POST", path, policy, origin=None).status, 403)
        for extra in ({"api_key": "fixture"}, {"provider": "hosted"}, {"site_id": "site-a"}):
            self.assertIn(admin.call("POST", path, {**policy, **extra}).status, (400, 422))
        with self.no_provider_transport(), patch.dict(os.environ, {
            "OPENASSETWATCH_AI_BASE_URL": "https://provider.invalid/v1",
            "OPENASSETWATCH_AI_EXTERNAL_ENABLED": "true", "OPENASSETWATCH_AI_API_KEY": "fixture",
        }):
            hosted = {**policy, "provider": "openai-compatible", "model": "example"}
            self.assertEqual(admin.call("POST", path, hosted).status, 400)
            self.assertEqual(admin.call("POST", path, policy).body, {**policy, "revision": 2})
            self.assertEqual(admin.call("POST", path, policy).status, 409)
            self.assertEqual(admin.call("GET", path).body, {**policy, "revision": 2})
        events = self.rows("SELECT reason FROM operator_auth_events WHERE event_type='advisor-configuration'")
        self.assertEqual(len(events), 1)
        self.assertIn("revision 2", events[0]["reason"])
        self.assertNotIn("fixture", events[0]["reason"])

    def test_sensor_reads_require_a_site_grant(self):
        operators = self.principals()
        path = "/hub/sensors?site_id="
        self.assertEqual(self.browser().call("GET", path + "site-a").status, 401)
        for who, site in (("alice","site-b"),("bob","site-a"),("carol","site-a")):
            self.assertEqual(operators[who].call("GET", path + site).status, 404)
        for who, site in (("alice","site-a"),("bob","site-b"),("admin","site-a")):
            reply = operators[who].call("GET", path + site)
            self.assertEqual(reply.status, 200, reply.body)
            self.assertEqual(reply.body, {"sensors": [], "data_as_of": None})

        self.assertEqual(operators["alice"].call("GET", "/hub/sensors").status, 400)

    def test_held_and_administrator_reads_with_real_sessions(self) -> None:
        # The identity modules bind the engine at import, like their own gated suites patch them.
        for module in ("app.endpoint_agent_identity", "app.sensor_identity"):
            for patcher in (patch(f"{module}.get_engine", return_value=self.database_engine),
                            patch(f"{module}.ensure_database_schema")):
                patcher.start()
                self.addCleanup(patcher.stop)
        principals = self.principals()
        for path in ("/kev/status", "/classifications", "/temporal/metrics", "/ai/status"):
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
                reply = principal.call("GET", path, headers=headers)
                self.assertRefused(reply, status, code)
                # The refusal envelope carries nothing but its detail and code, and is never cached.
                self.assertEqual(set(reply.body), {"detail", "code"})
                self.assertEqual(reply.header("Cache-Control"), "no-store")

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

    def test_every_protected_read_refuses_collector_credentials_and_mixed_principals(self) -> None:
        token, collector = "fixture-administrative-token-value", "fixture-collector-token-value"
        anonymous, admin = self.browser(), self.admin()
        with patch.dict(os.environ, {"OPENASSETWATCH_ADMIN_TOKEN": token, "OPENASSETWATCH_COLLECTOR_TOKEN": collector}):
            self.sweep(anonymous, 401, "authentication_required")
            self.sweep(anonymous, 401, "authentication_required", headers={"X-OpenAssetWatch-Collector-Token": collector})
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
                    self.assertEqual(reply.header("Cache-Control"), "no-store")

    def issue_agent_credential(self, site: str, platform: str = "linux") -> str:
        """A real endpoint-agent credential for ``site``, through enrollment and exchange."""

        from app.endpoint_agent_identity import create_agent_enrollment, exchange_agent_enrollment

        for patcher in (patch("app.endpoint_agent_identity.get_engine", return_value=self.database_engine),
                        patch("app.endpoint_agent_identity.ensure_database_schema")):
            patcher.start()
            self.addCleanup(patcher.stop)
        deployment = f"deployment-{site}"
        enrollment = create_agent_enrollment(site_id=site, requested_deployment_id=deployment,
                                             requested_display_name="Fixture Agent",
                                             requested_agent_type="endpoint-agent", expires_in_minutes=60,
                                             actor="api-admin-token")
        return exchange_agent_enrollment(enrollment_token=enrollment["enrollment_token"], installation_id=deployment,
                                         display_name="Fixture Agent", agent_version="0.1.0", platform=platform,
                                         architecture="amd64", agent_type="endpoint-agent")["agent_credential"]

    def test_the_collector_policy_read_keeps_the_collector_credential_only(self) -> None:
        """E13: the collector policy read stays a machine read; no operator or automation principal reaches it."""

        from app import main
        from app.database import create_policy_assignment, upsert_collector_policy

        collector_token, admin_token = "fixture-collector-token-value", "fixture-administrative-token-value"
        agent_credential = self.issue_agent_credential("site-a")
        policy = {"minimum_collector_version": "0.2.0", "license_status": "dev_mode",
                  "assigned_capabilities": ["device_inventory"], "denied_capabilities": ["open_detector"],
                  "policy": {"mode": "passive"}}
        upsert_collector_policy(policy_id="fixture-policy", policy_name="Fixture", policy_version=3,
                                policy_json=policy, enabled=True)
        create_policy_assignment(assignment_name="fixture", policy_id="fixture-policy", enabled=True, priority=10,
                                 collector_guid=None, collector_id="collector-assigned", deployment_id=None,
                                 platform=None, label_selector=None)
        machine, operator = self.browser(origin=None), self.admin()
        path = "/collectors/policy?collector_id={}"
        refused = (401, {"detail": "valid collector token required"})
        with patch.dict(os.environ, {"OPENASSETWATCH_COLLECTOR_TOKEN": collector_token,
                                     "OPENASSETWATCH_ADMIN_TOKEN": admin_token}):
            assigned = machine.call("GET", path.format("collector-assigned"),
                                    headers={"X-OpenAssetWatch-Collector-Token": collector_token})
            self.assertEqual(assigned.status, 200, assigned.body)
            self.assertEqual({key: assigned.body[key] for key in ("policy_id", "policy_version",
                                                                  "minimum_collector_version", "assigned_capabilities",
                                                                  "denied_capabilities", "policy")},
                             {"policy_id": "fixture-policy", "policy_version": 3, "minimum_collector_version": "0.2.0",
                              "assigned_capabilities": ["device_inventory"], "denied_capabilities": ["open_detector"],
                              "policy": {"mode": "passive"}})
            self.assertIsNone(assigned.header("Cache-Control"))
            default = machine.call("GET", path.format("collector-other"),
                                   headers={"X-OpenAssetWatch-Collector-Token": collector_token})
            self.assertEqual((default.status, default.body), (200, main.default_collector_policy_payload()))
            for name, principal, headers in (
                ("missing credential", machine, {}),
                ("wrong collector token", machine, {"X-OpenAssetWatch-Collector-Token": "wrong-token"}),
                ("operator session only", operator, {}),
                ("administrative token only", machine, {"X-OpenAssetWatch-Admin-Token": admin_token}),
                ("endpoint-agent credential only", machine, {"X-OpenAssetWatch-Agent-Credential": agent_credential}),
            ):
                with self.subTest(principal=name):
                    reply = principal.call("GET", path.format("collector-assigned"), headers=headers)
                    self.assertEqual((reply.status, reply.body), refused)

    def test_an_endpoint_credential_alone_reads_nothing(self) -> None:
        agent_credential = self.issue_agent_credential("site-a")
        self.sweep(self.browser(origin=None), 401, "authentication_required",
                   headers={"X-OpenAssetWatch-Agent-Credential": agent_credential})

    PIPELINE_SITES = {"site-a": ("host-a", (("fictional-native-library", "1.5.0"), ("fictional-native-helper", "3.0.0"))),
                      "site-b": ("host-b", (("fictional-native-library", "1.5.0"),))}

    def seed_pipeline(self, sites: dict[str, tuple[Any, Any]] | None = None) -> dict[str, Any]:
        """Two sites with real data: bound agents, check-ins, inventory, components, matches, findings and risk.

        Everything goes through the production write path: enrollment and
        credential exchange, credential authentication, canonical ingestion and
        its deterministic evaluation, and the authenticated check-in.
        """

        from app import main
        from app.advisory_catalog import load_catalog
        from app.advisory_store import SqlAdvisoryStore
        from app.canonical_ingestion import endpoint_envelope, ingest
        from app.endpoint_agent_contracts import EndpointInventoryRequest
        from app.endpoint_agent_identity import authenticate_agent_request, record_authenticated_agent_checkin

        now = datetime.now(timezone.utc).replace(microsecond=0)
        catalog, checksum = load_catalog(os.path.join(os.path.dirname(os.path.dirname(__file__)), "catalogs",
                                                      "synthetic-native-software-advisory-catalog.json"))
        SqlAdvisoryStore().import_catalog(catalog=catalog, checksum=checksum, imported_at=now)
        seeded: dict[str, Any] = {"now": now, "agents": {}}
        for site, (host, packages) in (sites or self.PIPELINE_SITES).items():
            hosts = (host,) if isinstance(host, str) else tuple(host)
            credential = self.issue_agent_credential(site)
            context = authenticate_agent_request(provided_token=credential)
            seeded["agents"][site] = context.agent_id
            record_authenticated_agent_checkin(context=context, received_at=now, payload={
                "agent_version": "0.1.0", "platform": "linux", "architecture": "amd64", "hostname": hosts[0],
                "health": "healthy", "observed_at": now.isoformat()})
            for index, asset_name in enumerate(hosts):
                batch = f"batch-{site}-{asset_name}" if index else f"batch-{site}"
                payload = EndpointInventoryRequest.model_validate({
                    "schema_version": "oaw.endpoint-inventory.v1", "inventory_batch_id": batch,
                    "observed_at": now.isoformat(), "inventory_mode": "complete", "agent_version": "0.1.0",
                    "platform": "linux", "architecture": "amd64",
                    "software_sources": [{"source_id": "linux-dpkg", "platform": "linux", "status": "complete",
                                          "observed_at": now.isoformat(), "record_count": len(packages),
                                          "truncated": False}],
                    "assets": [{"asset_id": asset_name, "hostname": f"{asset_name}.example.test",
                                "os": "Fictional Linux 1", "platform": "linux", "architecture": "amd64",
                                "components": [{"component_type": "operating-system-package", "ecosystem": "deb",
                                                "name": name, "version": version, "architecture": "amd64",
                                                "package_manager": "dpkg", "install_scope": "system",
                                                "collection_source_id": "linux-dpkg",
                                                "source_record_id": f"{name}:amd64",
                                                "evidence_method": "dpkg-native-query",
                                                "observed_at": now.isoformat(), "confidence": 0.95}
                                               for name, version in packages]}]})
                acknowledgement = ingest(endpoint_envelope(payload=payload, context=context, received_at=now))
                main._run_canonical_inventory_evaluation(canonical_collection_id=acknowledgement.canonical_collection_id)
        return seeded

    def grant(self, admin: Browser, operator_id: str, site: str, role: str) -> None:
        revision = admin.call("GET", f"/admin/operators/{operator_id}").body["revision"]
        reply = admin.call("POST", f"/admin/operators/{operator_id}/site-grants",
                           {"expected_revision": revision, "site_id": site, "role": role})
        self.assertEqual(reply.status, 200, reply.body)

    def revoke(self, admin: Browser, operator_id: str, site: str) -> None:
        revision = admin.call("GET", f"/admin/operators/{operator_id}").body["revision"]
        reply = admin.call("POST", f"/admin/operators/{operator_id}/site-grants/{site}/revoke",
                           {"expected_revision": revision})
        self.assertEqual(reply.status, 200, reply.body)

    def body(self, principal: Browser, path: str, status: int = 200) -> Any:
        reply = principal.call("GET", path)
        self.assertEqual(reply.status, status, (path, reply.body))
        self.assertEqual(reply.header("Cache-Control"), "no-store")
        return reply.body

    def assertParity(self, principal: Browser, foreign: str, missing: str) -> None:
        """A foreign object or site answers exactly like a missing one."""

        first, second = principal.call("GET", foreign), principal.call("GET", missing)
        self.assertEqual((first.status, first.body), (second.status, second.body), foreign)

    def test_pipeline_reads_follow_the_grants_with_exact_oracles(self) -> None:
        """Agents, Control Tower, components, findings, work events, importance, risk and metrics.

        Site A has one host with two packages (one vulnerable), site B one host
        with one vulnerable package, and site C is granted but has no data.
        """

        from app.asset_importance_store import SqlAssetImportanceStore
        from app.finding_work_store import SqlFindingWorkStore

        with self.database_engine.begin() as connection:
            connection.execute(text("INSERT INTO sites (site_id, name) VALUES ('site-c', 'Site C')"))
        seeded = self.seed_pipeline()
        now = seeded["now"]
        admin = self.admin()
        _, alice = self.ready_operator(admin, "alice", site="site-a")
        _, bob = self.ready_operator(admin, "bob", site="site-b", role="responder")
        dana_summary, dana = self.ready_operator(admin, "dana", site="site-a", role="reviewer")
        self.grant(admin, dana_summary["operator_id"], "site-b", "viewer")
        _, erin = self.ready_operator(admin, "erin", site="site-c")
        _, carol = self.ready_operator(admin, "carol")
        visible = {"admin": {"site-a", "site-b"}, "alice": {"site-a"}, "bob": {"site-b"}, "dana": {"site-a", "site-b"},
                   "erin": set(), "carol": set()}
        principals = {"admin": admin, "alice": alice, "bob": bob, "dana": dana, "erin": erin, "carol": carol}
        findings = {row["site_id"]: row["finding_id"] for row in self.rows(
            "SELECT site_id, finding_id FROM findings WHERE rule_id = 'vulnerable-component'")}
        events = SqlFindingWorkStore()
        events.create_work_item(findings["site-a"], actor="fixture", owner_kind="team", owner_label="Net Ops",
                                note="checked", at=now)
        importance = SqlAssetImportanceStore()
        importance.assign("site-a", "host-a", importance="critical", reason="fixture", actor="fixture",
                          expected_revision=None, at=now)
        importance.assign("site-b", "host-b", importance="high", reason="fixture", actor="fixture",
                          expected_revision=None, at=now)
        expected = {"site-a": {"components": 2, "findings": 2, "assets": {"host-a"}},
                    "site-b": {"components": 1, "findings": 2, "assets": {"host-b"}}}
        everything = {path: self.body(admin, path) for path in ("/components", "/findings", "/risk/summary")}

        for name, principal in principals.items():
            sites = visible[name]
            with self.subTest(principal=name):
                agents = self.body(principal, "/agents")["agents"]
                self.assertEqual({(row["site_id"], row["agent_id"]) for row in agents},
                                 {(site, seeded["agents"][site]) for site in sites})
                check_ins = self.body(principal, "/control-tower/check-ins")["check_ins"]
                self.assertEqual(sorted(row["site_id"] for row in check_ins), sorted(sites))
                assets = self.body(principal, "/control-tower/assets")["assets"]
                self.assertEqual({row["asset_id"] for row in assets},
                                 set().union(*(expected[site]["assets"] for site in sites)))
                for path, key in (("/components", "components"), ("/findings", "findings")):
                    listed = self.body(principal, path)
                    self.assertEqual(listed["total"], sum(expected[site][key] for site in sites))
                    # The same rows, in the administrator's order, restricted to the granted sites.
                    self.assertEqual([item["site_id"] for item in listed["items"]],
                                     [item["site_id"] for item in everything[path]["items"] if item["site_id"] in sites])
                summary = self.body(principal, "/risk/summary")
                self.assertEqual(summary["sites"],
                                 [row for row in everything["/risk/summary"]["sites"] if row["site_id"] in sites])
                self.assertEqual(sorted(row["finding_count"] for row in summary["sites"]),
                                 [expected[site]["findings"] for site in sorted(sites)])
                listed_importance = self.body(principal, "/asset-importance")
                self.assertEqual({(item["site_id"], item["asset_id"], item["importance"])
                                  for item in listed_importance["items"]},
                                 {(site, *row) for site, row in (("site-a", ("host-a", "critical")),
                                                                 ("site-b", ("host-b", "high"))) if site in sites})
                for site in ("site-a", "site-b"):
                    host = next(iter(expected[site]["assets"]))
                    paths = (f"/components/assets/{host}?site_id={site}", f"/findings/{findings[site]}/work-item/events",
                             f"/sites/{site}/assets/{host}/importance", f"/risk/assets/{host}?site_id={site}",
                             f"/metrics/findings.open-by-band?site_id={site}")
                    missing = (f"/components/assets/host-missing?site_id={site}",
                               "/findings/fnd_" + "0" * 32 + "/work-item/events",
                               "/sites/nowhere/assets/host-missing/importance",
                               "/risk/assets/host-missing?site_id=nowhere",
                               "/metrics/findings.open-by-band?site_id=nowhere")
                    if site in sites:
                        self.assertEqual(self.body(principal, paths[0])["total"], expected[site]["components"])
                        self.assertEqual(self.body(principal, paths[2])["importance"],
                                         "critical" if site == "site-a" else "high")
                        self.assertEqual(self.body(principal, paths[3])["finding_count"], expected[site]["findings"])
                        metric = self.body(principal, paths[4])
                        self.assertEqual((metric["status"], metric["filters"]["site_id"], metric["total"]["value"]),
                                         ("measured", site, float(expected[site]["findings"])))
                        self.assertEqual({row["dimensions"]["action_band"]: row["value"] for row in metric["breakdown"]},
                                         {"act-now": 0.0, "prioritize": 0.0, "plan": 2.0, "monitor": 0.0,
                                          "no-current-decision": 0.0})
                        if site == "site-a":
                            self.assertEqual(self.body(principal, paths[1])["total"], 1)
                    else:
                        for foreign, absent in zip(paths, missing):
                            if foreign.startswith("/components/"):
                                # A foreign site is an empty page, like an asset with no components.
                                self.assertEqual(self.body(principal, foreign), self.body(principal, absent))
                            elif site == "site-a" or "work-item" not in foreign:
                                self.assertParity(principal, foreign, absent)

        # Pagination: the second page of one is the second row, with the full total.
        page = self.body(dana, "/components?limit=1&offset=1")
        self.assertEqual((page["total"], page["limit"], page["offset"]), (3, 1, 1))
        self.assertEqual(page["items"], [self.body(dana, "/components")["items"][1]])
        # An explicit foreign site gives the same empty page as a site that does not exist.
        self.assertEqual(self.body(bob, "/components?site_id=site-a"), self.body(bob, "/components?site_id=nowhere"))
        self.assertEqual(self.body(dana, "/findings?site_id=site-a")["total"], 2)
        # Cutoffs: nothing updated after now plus an hour, or before the seed.
        later = (now + timedelta(hours=1)).isoformat().replace("+00:00", "Z")
        earlier = (now - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
        self.assertEqual(self.body(dana, f"/findings?updated_after={later}")["total"], 0)
        self.assertEqual(self.body(dana, f"/findings?updated_before={earlier}")["total"], 0)
        self.assertEqual(self.body(dana, f"/findings?updated_after={earlier}")["total"], 4)
        # Every site role reads site A identically.
        for path in ("/findings?site_id=site-a", "/components?site_id=site-a", "/risk/sites/site-a"):
            self.assertEqual(self.body(alice, path), self.body(dana, path))

    def test_legacy_site_claims_do_not_reach_a_site_readers_control_tower(self) -> None:  # E14, E16 (and E06, E15 below)
        """E14 and E16: a legacy observation names its own site, so it never enters a site reader's view.

        Site A holds one bound host. A legacy collector then claims site A for a
        new device, a new network address and a newer sighting of the bound
        host, and an anonymous legacy check-in claims site A for a new agent.
        The site A reader's asset list and every summary counter stay exactly
        as they were, and no claimed hostname or address appears. The
        administrator sees the legacy rows.
        """

        self.seed_pipeline()
        admin = self.admin()
        _, alice = self.ready_operator(admin, "alice", site="site-a")
        assets_before = self.body(alice, "/control-tower/assets")
        summary_before = self.body(alice, "/control-tower/summary")
        self.assertEqual([row["asset_id"] for row in assets_before["assets"]], ["host-a"])
        self.assertEqual(summary_before, {"site_count": 1, "agent_count": 1, "checkin_count": 1, "asset_count": 1,
                                          "evidence_count": assets_before["assets"][0]["evidence_count"]})
        admin_before = self.body(admin, "/control-tower/summary")

        collector_token = "fixture-collector-token-value"
        machine = self.browser(origin=None)
        claimed = {"schema_version": "1.0", "collector_guid": "22222222-2222-4222-8222-222222222222",
                   "collector_id": "legacy-claimer", "collector_name": "Legacy claimer", "collector_version": "0.1.0",
                   "mode": "passive", "collected_at": datetime.now(timezone.utc).isoformat(),
                   "deployment": {"site_id": "site-a", "deployment_id": "site-a"},
                   "supported_capabilities": ["device_inventory"], "enabled_capabilities": ["device_inventory"],
                   "device": {"asset_id": "legacy-device", "hostname": "legacy-device.example.test",
                              "primary_ip": "10.66.0.9"},
                   "network": [{"asset_id": "host-a", "ip_address": "10.66.0.8", "mac_address": "02:00:00:66:00:08"},
                               {"ip_address": "10.66.0.10", "mac_address": "02:00:00:66:00:10"}]}
        with patch.dict(os.environ, {"OPENASSETWATCH_COLLECTOR_TOKEN": collector_token}):
            reply = machine.call("POST", "/collectors/inventory", claimed, csrf=None,
                                 headers={"X-OpenAssetWatch-Collector-Token": collector_token})
            self.assertEqual(reply.status, 200, reply.body)
        reply = machine.call("POST", "/agents/check-in", {"site_id": "site-a", "agent_id": "legacy-agent-claimer",
                                                          "hostname": "legacy-agent.example.test",
                                                          "version": "0.1.0"}, csrf=None)
        self.assertEqual(reply.status, 200, reply.body)

        admin_assets = {row["asset_id"]: row for row in self.body(admin, "/control-tower/assets")["assets"]}
        self.assertTrue({"legacy-device", "02:00:00:66:00:10"} <= set(admin_assets), sorted(admin_assets))
        admin_after = self.body(admin, "/control-tower/summary")
        self.assertGreater(admin_after["asset_count"], admin_before["asset_count"])
        self.assertEqual(admin_after["agent_count"], admin_before["agent_count"] + 1)
        self.assertEqual(admin_after["checkin_count"], admin_before["checkin_count"] + 1)

        assets_after = self.body(alice, "/control-tower/assets")
        self.assertEqual(assets_after, assets_before)
        self.assertEqual(self.body(alice, "/control-tower/summary"), summary_before)
        for leaked in ("legacy-device", "10.66.0.8", "10.66.0.9", "10.66.0.10", "02:00:00:66", "legacy-agent"):
            self.assertNotIn(leaked, json.dumps(assets_after))
        self.check_agents_and_check_ins_keep_proven_history(admin, alice, machine, collector_token)

    def check_agents_and_check_ins_keep_proven_history(self, admin: Browser, alice: Browser, machine: Browser,
                                                       collector_token: str) -> None:
        """E06, E15 and E16: agents, check-ins and their counters count only what the server proved.

        A check-in is proven by the audit record the server wrote when it
        accepted that check-in with a bound credential, so it stays visible
        after the credential is rotated and the agent revoked. A legacy
        check-in, and a sensor check-in sent with the shared development
        token, name their own site and agent: they are withheld. Site B's
        proven rows are foreign to the site A reader.
        """

        from app.endpoint_agent_identity import revoke_agent, rotate_agent_credential

        # The sensor module binds its own engine at import; point it at this test's database.
        for patcher in (patch("app.sensor_identity.get_engine", return_value=self.database_engine),
                        patch("app.sensor_identity.ensure_database_schema")):
            patcher.start()
            self.addCleanup(patcher.stop)
        agents = {row["site_id"]: row["agent_id"] for row in self.rows(
            "SELECT site_id, agent_id FROM agent_enrollments WHERE identity_status = 'active'")}
        with patch.dict(os.environ, {"OPENASSETWATCH_COLLECTOR_TOKEN": collector_token}):
            reply = machine.call("POST", "/sensors/check-in", {"site_id": "site-a", "sensor_id": "sensor-claimer",
                                                               "sensor_name": "Claimed sensor"}, csrf=None,
                                 headers={"X-OpenAssetWatch-Collector-Token": collector_token})
            self.assertEqual(reply.status, 200, reply.body)
        reply = machine.call("POST", "/agents/check-in", {"site_id": "site-a", "hostname": "anonymous.example.test"},
                             csrf=None)
        self.assertEqual(reply.status, 200, reply.body)

        def bound_check_in(credential: str) -> int:
            body = {"agent_version": "0.1.0", "platform": "linux", "architecture": "amd64", "hostname": "host-a",
                    "health": "healthy", "observed_at": datetime.now(timezone.utc).isoformat()}
            return machine.call("POST", "/agents/check-in", body, csrf=None,
                                headers={"X-OpenAssetWatch-Agent-Credential": credential}).status

        # Rotate, check in with the new credential, then revoke: history stays, new check-ins stop.
        rotated = rotate_agent_credential(agents["site-a"], actor="fixture")["agent_credential"]
        self.assertEqual(bound_check_in(rotated), 200)
        proven = self.rows("SELECT id, agent_id FROM agent_checkins WHERE site_id = 'site-a' "
                           "AND agent_id = :agent ORDER BY received_at DESC, id DESC", agent=agents["site-a"])
        self.assertEqual(len(proven), 2)
        before_revoke = self.body(alice, "/control-tower/check-ins")
        revoke_agent(agents["site-a"], actor="fixture")
        self.assertEqual(bound_check_in(rotated), 401)

        check_ins = self.body(alice, "/control-tower/check-ins")
        self.assertEqual([(row["id"], row["agent_id"]) for row in check_ins["check_ins"]],
                         [(row["id"], row["agent_id"]) for row in proven])
        self.assertEqual(check_ins, before_revoke)
        listed = self.body(alice, "/agents")["agents"]
        self.assertEqual([(row["agent_id"], row["identity_status"]) for row in listed],
                         [(agents["site-a"], "revoked")])
        summary = self.body(alice, "/control-tower/summary")
        self.assertEqual((summary["agent_count"], summary["checkin_count"]), (len(listed), len(proven)))
        self.assertEqual(summary["site_count"], 1)
        for leaked in ("legacy-agent", "sensor-claimer", "anonymous.example.test", agents["site-b"]):
            self.assertNotIn(leaked, json.dumps([check_ins, listed]))

        # The administrator's view is unchanged: every row, proven or not.
        admin_agents = {row["agent_id"] for row in self.body(admin, "/agents")["agents"]}
        self.assertTrue({agents["site-a"], agents["site-b"], "legacy-agent-claimer"} <= admin_agents, admin_agents)
        admin_check_ins = {row["agent_id"] for row in self.body(admin, "/control-tower/check-ins?limit=100")["check_ins"]}
        self.assertTrue({agents["site-a"], agents["site-b"], "legacy-agent-claimer", "sensor-claimer", None}
                        <= admin_check_ins, admin_check_ins)
        total = self.rows("SELECT COUNT(*) AS n FROM agent_checkins")[0]["n"]
        self.assertEqual(self.body(admin, "/control-tower/summary")["checkin_count"], total)

    def test_site_readers_see_only_proven_agent_fields(self) -> None:
        """E06: a proven agent's displayed fields and order come only from proven evidence.

        A shared-development sensor check-in may name a bound sensor and
        rewrite its stored name, version, hostname and freshness; an old
        stored row may hold anything. For a site reader every agent shows the
        values of its latest proven check-in (none for a sensor, whose
        check-ins are never proven), the mode its agent type fixes, its
        identifier when no proven name exists, and freshness from proven
        check-ins or its bound credential's last use. Administrators and the
        machine routes are unchanged.
        """

        from app.endpoint_agent_identity import rotate_agent_credential
        from app.sensor_identity import create_sensor_enrollment, exchange_sensor_enrollment

        for patcher in (patch("app.sensor_identity.get_engine", return_value=self.database_engine),
                        patch("app.sensor_identity.ensure_database_schema")):
            patcher.start()
            self.addCleanup(patcher.stop)
        seeded = self.seed_pipeline()
        endpoint = seeded["agents"]["site-a"]
        admin = self.admin()
        _, alice = self.ready_operator(admin, "alice", site="site-a")
        machine = self.browser(origin=None)
        enrollment = create_sensor_enrollment(site_id="site-a", requested_sensor_id=None,
                                              requested_sensor_name="Lobby sensor",
                                              sensor_type="passive-network-sensor")
        credential = exchange_sensor_enrollment(enrollment_token=enrollment["enrollment_token"], sensor_id="sensor-a1",
                                                sensor_name="Lobby sensor", sensor_type="passive-network-sensor",
                                                sensor_version="1.0.0", platform="linux")["sensor_credential"]

        def sensor_check_in(token: str, name: str, version: str) -> int:
            return machine.call("POST", "/sensors/check-in", {"site_id": "site-a", "sensor_id": "sensor-a1",
                                                             "sensor_name": name, "sensor_version": version},
                                csrf=None, headers={"X-OpenAssetWatch-Collector-Token": token}).status

        self.assertEqual(sensor_check_in(credential, "Lobby sensor", "1.0.0"), 200)  # Bound: proven freshness.
        proven_seen = self.rows("SELECT MAX(last_used_at) AS at FROM sensor_credentials "
                                "WHERE sensor_id = 'sensor-a1'")[0]["at"]
        # A newer bound endpoint check-in, so proven order puts the endpoint first.
        rotated = rotate_agent_credential(endpoint, actor="fixture")["agent_credential"]
        self.assertEqual(machine.call("POST", "/agents/check-in", {
            "agent_version": "0.1.0", "platform": "linux", "architecture": "amd64", "hostname": "host-a",
            "health": "healthy", "observed_at": datetime.now(timezone.utc).isoformat()}, csrf=None,
            headers={"X-OpenAssetWatch-Agent-Credential": rotated}).status, 200)
        # The shared development token names the bound sensor; the machine route still accepts it.
        shared = "fixture-shared-development-token"
        with patch.dict(os.environ, {"OPENASSETWATCH_COLLECTOR_TOKEN": shared}):
            self.assertEqual(sensor_check_in(shared, "spoofed-name", "6.6.6"), 200)
        self.assertEqual(self.rows("SELECT display_name, version FROM agent_enrollments WHERE agent_id = 'sensor-a1'"),
                         [{"display_name": "spoofed-name", "version": "6.6.6"}])
        # An old stored row with values no proven writer set, and a freshness in the future.
        with self.database_engine.begin() as connection:
            connection.execute(text(
                "UPDATE agent_enrollments SET display_name = 'old-stored-name', hostname = 'old-host.example.test', "
                "version = '0.0.1', mode = 'old-mode', last_seen_at = NOW() + INTERVAL '1 day', "
                "updated_at = NOW() + INTERVAL '1 day' WHERE agent_id = 'sensor-a1'"))
            connection.execute(text(
                "UPDATE agent_enrollments SET display_name = 'old-endpoint-name', hostname = 'old-endpoint-host', "
                "platform = 'old-platform', architecture = 'old-arch', version = '9.9.9', mode = 'old-endpoint-mode', "
                "last_seen_at = NOW() + INTERVAL '2 days' WHERE agent_id = :agent"), {"agent": endpoint})
        proven_check_in = self.rows("SELECT received_at FROM agent_checkins WHERE agent_id = :agent "
                                    "ORDER BY received_at DESC LIMIT 1", agent=endpoint)[0]["received_at"]

        listed = self.body(alice, "/agents")["agents"]
        self.assertEqual([row["agent_id"] for row in listed], [endpoint, "sensor-a1"])
        endpoint_row, sensor_row = listed
        fields = ("display_name", "hostname", "platform", "architecture", "version", "mode")
        self.assertEqual({key: endpoint_row[key] for key in fields},
                         {"display_name": "host-a", "hostname": "host-a", "platform": "linux",
                          "architecture": "amd64", "version": "0.1.0", "mode": "endpoint-inventory"})
        self.assertEqual(datetime.fromisoformat(endpoint_row["last_seen_at"]), proven_check_in)
        self.assertEqual({key: sensor_row[key] for key in fields},
                         {"display_name": "sensor-a1", "hostname": None, "platform": None, "architecture": None,
                          "version": None, "mode": "passive-network"})
        self.assertEqual(datetime.fromisoformat(sensor_row["last_seen_at"]), proven_seen)
        for row in listed:
            self.assertLessEqual(datetime.fromisoformat(row["updated_at"]), datetime.now(timezone.utc))
        for leaked in ("spoofed-name", "6.6.6", "old-stored-name", "old-host", "0.0.1", "old-mode",
                       "old-endpoint", "old-platform", "old-arch", "9.9.9"):
            self.assertNotIn(leaked, json.dumps(listed))
        self.assertEqual(self.body(alice, "/control-tower/summary")["agent_count"], len(listed))

        # The administrator reads the stored rows exactly as before, in stored order.
        stored = {row["agent_id"]: row for row in self.body(admin, "/agents")["agents"]}
        self.assertEqual((stored["sensor-a1"]["display_name"], stored["sensor-a1"]["version"],
                          stored["sensor-a1"]["hostname"], stored["sensor-a1"]["mode"]),
                         ("old-stored-name", "0.0.1", "old-host.example.test", "old-mode"))
        self.assertEqual((stored[endpoint]["display_name"], stored[endpoint]["version"]),
                         ("old-endpoint-name", "9.9.9"))
        self.assertEqual(list(stored)[:2], [endpoint, "sensor-a1"])

    def ingest_host(self, site: str, host: str, packages: tuple[tuple[str, str], ...]) -> None:
        """A newer bound observation in one site, through the production write path and its evaluation."""

        from app import main
        from app.canonical_ingestion import endpoint_envelope, ingest
        from app.endpoint_agent_contracts import EndpointInventoryRequest
        from app.endpoint_agent_identity import authenticate_agent_request

        context = authenticate_agent_request(provided_token=self.issue_agent_credential(site))
        now = datetime.now(timezone.utc).replace(microsecond=0)
        payload = EndpointInventoryRequest.model_validate({
            "schema_version": "oaw.endpoint-inventory.v1", "inventory_batch_id": f"batch-{site}-{host}-{now.timestamp()}",
            "observed_at": now.isoformat(), "inventory_mode": "complete", "agent_version": "0.1.0",
            "platform": "linux", "architecture": "amd64",
            "software_sources": [{"source_id": "linux-dpkg", "platform": "linux", "status": "complete",
                                  "observed_at": now.isoformat(), "record_count": len(packages), "truncated": False}],
            "assets": [{"asset_id": host, "hostname": f"{host}.example.test", "os": "Fictional Linux 1",
                        "platform": "linux", "architecture": "amd64",
                        "components": [{"component_type": "operating-system-package", "ecosystem": "deb",
                                        "name": name, "version": version, "architecture": "amd64",
                                        "package_manager": "dpkg", "install_scope": "system",
                                        "collection_source_id": "linux-dpkg", "source_record_id": f"{name}:amd64",
                                        "evidence_method": "dpkg-native-query", "observed_at": now.isoformat(),
                                        "confidence": 0.95} for name, version in packages]}]})
        main._run_canonical_inventory_evaluation(canonical_collection_id=ingest(
            endpoint_envelope(payload=payload, context=context, received_at=now)).canonical_collection_id)

    def test_site_risk_and_metrics_hold_against_higher_newer_foreign_changes(self) -> None:
        """Rows 48 and 51: site A's risk and metrics, exactly, before and after site B grows.

        Site B then gains a host with more vulnerable packages and a newer
        remediation report. Site A's counts, ranks under a limit, ratio
        denominator, report window cutoffs and source freshness do not move.
        """

        from app.finding_work_store import SqlFindingWorkStore

        self.seed_pipeline()
        admin = self.admin()
        _, alice = self.ready_operator(admin, "alice", site="site-a")
        findings = {row["site_id"]: row["finding_id"] for row in self.rows(
            "SELECT site_id, finding_id FROM findings WHERE rule_id = 'vulnerable-component' ORDER BY finding_id")}
        work = SqlFindingWorkStore()
        reported_at = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=10)
        item = work.create_work_item(findings["site-a"], actor="fixture", owner_kind=None, owner_label=None,
                                     note=None, at=reported_at - timedelta(minutes=1))
        work.change_status(findings["site-a"], actor="fixture", status="done",
                           expected_revision=item["revision"], note=None, at=reported_at)
        # A later evaluation of site A records an outcome for its report.
        self.ingest_host("site-a", "host-a", self.PIPELINE_SITES["site-a"][1])
        severity = {row["severity"]: row["count"] for row in self.rows(
            "SELECT severity, COUNT(*) AS count FROM findings WHERE site_id = 'site-a' "
            "AND status IN ('active', 'acknowledged') GROUP BY severity")}
        before_cut = (reported_at - timedelta(seconds=1)).isoformat().replace("+00:00", "Z")
        after_cut = (reported_at + timedelta(seconds=1)).isoformat().replace("+00:00", "Z")
        metric = "/metrics/{}?site_id=site-a"
        paths = {"risk": "/risk/summary", "risk-top": "/risk/summary?limit=1", "risk-site": "/risk/sites/site-a",
                 "open": metric.format("findings.open-by-band"), "reports": metric.format("remediation.reports"),
                 "rate": metric.format("remediation.verification-rate"),
                 "reports-before": metric.format("remediation.reports") + f"&end={before_cut}",
                 "reports-after": metric.format("remediation.reports") + f"&start={after_cut}"}

        def read() -> dict[str, Any]:
            result = {}
            for key, path in paths.items():
                body = self.body(alice, path)
                if key not in ("risk", "risk-top", "risk-site"):
                    # Request-time values: when it was computed and any window bound not given.
                    body = {name: value for name, value in body.items() if name != "computed_at"}
                    body["time_range"] = {bound: (value if f"{bound}=" in path else None)
                                          for bound, value in body["time_range"].items()}
                result[key] = body
            return result

        before = read()
        risk = before["risk"]
        self.assertEqual([(row["site_id"], row["asset_count"], row["finding_count"]) for row in risk["sites"]],
                         [("site-a", 1, 2)])
        self.assertEqual([(row["asset_id"], row["finding_count"]) for row in risk["assets"]], [("host-a", 2)])
        self.assertEqual(risk["active_findings_by_severity"], severity)
        self.assertEqual(before["risk-top"]["assets"], risk["assets"][:1])
        self.assertEqual(before["risk-site"], risk["sites"][0])
        self.assertEqual(before["open"]["total"]["value"], 2.0)
        self.assertEqual((before["reports"]["status"], before["reports"]["status_reasons"],
                          before["reports"]["total"]["value"]), ("partial", ["HISTORY_STARTS_AFTER_WINDOW_START"], 1.0))
        observed = {key: (before[key]["status"], before[key]["status_reasons"], before[key]["total"]["value"],
                          before[key]["total"]["numerator"], before[key]["total"]["denominator"])
                    for key in ("reports-before", "reports-after", "rate")}
        # The window ending before the report has no history yet; the one starting after it counts none.
        self.assertEqual(observed, {
            "reports-before": ("not-measured", ["NO_HISTORY_IN_WINDOW"], None, None, None),
            "reports-after": ("partial", ["HISTORY_STARTS_AFTER_WINDOW_START"], 0.0, None, None),
            "rate": ("partial", ["HISTORY_STARTS_AFTER_WINDOW_START"], 0.0, 0, 1)})
        freshness = {row["source"]: row["latest_record_at"] for row in before["rate"]["source_freshness"]}
        self.assertEqual(set(freshness), {"finding-evaluation", "work-events"})
        self.assertTrue(all(freshness.values()), freshness)

        # Site B: a newer report, then a new host with more vulnerable packages whose
        # evaluation is newer than anything in site A and records B's outcome.
        item = work.create_work_item(findings["site-b"], actor="fixture", owner_kind=None, owner_label=None,
                                     note=None, at=reported_at + timedelta(minutes=2))
        work.change_status(findings["site-b"], actor="fixture", status="done",
                           expected_revision=item["revision"], note=None, at=reported_at + timedelta(minutes=3))
        from app.asset_importance_store import SqlAssetImportanceStore

        SqlAssetImportanceStore().assign("site-b", "host-b", importance="critical", reason="fixture", actor="fixture",
                                         expected_revision=None, at=datetime.now(timezone.utc))
        both = (("fictional-native-library", "1.5.0"), ("fictional-native-helper", "3.0.0"))
        self.ingest_host("site-b", "host-b", both)
        self.ingest_host("site-b", "host-b9", both)
        b_rate = self.body(admin, "/metrics/remediation.verification-rate?site_id=site-b")["total"]
        self.assertEqual(b_rate["denominator"], 1)
        # Site B now has more assets, more findings and the newest evaluation. The synthetic
        # catalog scores every host 30, so site A sorts first on the tie (score, then site).
        admin_risk = self.body(admin, "/risk/summary")
        self.assertEqual([(r["site_id"], r["score"], r["asset_count"], r["finding_count"]) for r in admin_risk["sites"]],
                         [("site-a", 30, 1, 2), ("site-b", 30, 2, 4)])
        self.assertEqual(self.body(admin, "/risk/summary?limit=1")["assets"][0]["site_id"], "site-a")
        # The grant filter applies before the limit: a site B reader's top asset is from B.
        _, bob = self.ready_operator(admin, "bob", site="site-b")
        self.assertEqual([row["site_id"] for row in self.body(bob, "/risk/summary?limit=1")["assets"]], ["site-b"])
        self.assertEqual(read(), before)

    def test_vulnerability_reads_follow_the_grants(self) -> None:
        """Rows 60 to 62: populated vulnerability pages, scoped by grant, over HTTP.

        Each page holds exactly the published match fields. The library
        installed in both sites gives one advisory shared by A and B; the
        oracle is the store call the handler makes, with the site list the
        gate yields.
        """

        from app import main
        from app.vulnerability_contracts import VulnerabilityMatchResponse

        with self.database_engine.begin() as connection:
            connection.execute(text("INSERT INTO sites (site_id, name) VALUES ('site-c', 'Site C')"))
        self.seed_pipeline()
        store = main._vulnerability_store()
        published = set(VulnerabilityMatchResponse.model_fields)

        def expected(sites: tuple[str, ...] | None, **filters: Any) -> list[tuple[str, str]]:
            page = store.list_matches(authorized_sites=sites, limit=200, **filters)
            return [(item["match_id"], item["site_id"]) for item in page["items"]]

        def read(principal: Browser, path: str) -> list[tuple[str, str]]:
            page = self.body(principal, path)
            for item in page["items"]:
                self.assertEqual(set(item), published, path)
            self.assertEqual(page["total"], len(page["items"]), path)
            return [(item["match_id"], item["site_id"]) for item in page["items"]]

        everything = expected(None)
        site_a, site_b = expected(("site-a",)), expected(("site-b",))
        self.assertEqual({site for _, site in site_a}, {"site-a"})
        self.assertEqual({site for _, site in site_b}, {"site-b"})
        self.assertEqual(sorted(site_a + site_b), sorted(everything))
        advisories = {}
        for item in store.list_matches(authorized_sites=None, limit=200)["items"]:
            advisories.setdefault(item["advisory_id"], set()).add(item["site_id"])
        shared = [advisory for advisory, sites in advisories.items() if sites == {"site-a", "site-b"}]
        self.assertEqual(len(shared), 1, advisories)
        shared = shared[0]

        admin = self.admin()
        _, alice = self.ready_operator(admin, "alice", site="site-a")
        _, bob = self.ready_operator(admin, "bob", site="site-b", role="responder")
        dana_summary, dana = self.ready_operator(admin, "dana", site="site-a", role="reviewer")
        self.grant(admin, dana_summary["operator_id"], "site-b", "viewer")
        _, erin = self.ready_operator(admin, "erin", site="site-c")
        _, carol = self.ready_operator(admin, "carol")
        grants = {"admin": (admin, None), "alice": (alice, ("site-a",)), "bob": (bob, ("site-b",)),
                  "dana": (dana, ("site-a", "site-b")), "erin": (erin, ("site-c",)), "carol": (carol, ())}
        for name, (principal, sites) in grants.items():
            with self.subTest(principal=name):
                self.assertEqual(read(principal, "/vulnerabilities?limit=200"), expected(sites))
                self.assertEqual(read(principal, f"/vulnerabilities/advisories/{shared}"),
                                 expected(sites, advisory_id=shared))
        self.assertEqual(len(expected(None, advisory_id=shared)), 2)
        self.assertEqual(read(alice, f"/vulnerabilities/advisories/{shared}"),
                         expected(("site-a",), advisory_id=shared))
        # Positive asset pages, then hidden pages that read like missing ones.
        self.assertEqual(read(alice, "/vulnerabilities/assets/host-a?site_id=site-a"),
                         expected(("site-a",), site_id="site-a", asset_id="host-a"))
        self.assertEqual(read(bob, "/vulnerabilities/assets/host-b?site_id=site-b"),
                         expected(("site-b",), site_id="site-b", asset_id="host-b"))
        self.assertEqual(read(dana, "/vulnerabilities?site_id=site-a&limit=200"), site_a)
        self.assertTrue(site_a and site_b)
        for principal, foreign, missing in (
                (alice, "/vulnerabilities?site_id=site-b", "/vulnerabilities?site_id=nowhere"),
                (alice, "/vulnerabilities/assets/host-b?site_id=site-b", "/vulnerabilities/assets/nothing?site_id=nowhere"),
                (bob, "/vulnerabilities/assets/host-a?site_id=site-a", "/vulnerabilities/assets/nothing?site_id=nowhere")):
            self.assertEqual(read(principal, foreign), [])
            self.assertParity(principal, foreign, missing)
        unknown = "adv_" + "0" * 32
        self.assertEqual(read(carol, f"/vulnerabilities/advisories/{shared}"), [])
        self.assertParity(carol, f"/vulnerabilities/advisories/{shared}", f"/vulnerabilities/advisories/{unknown}")

    def test_grant_changes_and_foreign_mutations_move_only_the_granted_view(self) -> None:
        from app import main
        from app.canonical_ingestion import endpoint_envelope, ingest
        from app.endpoint_agent_contracts import EndpointInventoryRequest
        from app.endpoint_agent_identity import authenticate_agent_request

        self.seed_pipeline()
        admin = self.admin()
        summary, alice = self.ready_operator(admin, "alice", site="site-a", role="reviewer")
        views = ("/findings", "/components", "/risk/summary", "/agents", "/control-tower/assets",
                 "/control-tower/check-ins", "/asset-importance")
        before = {path: self.body(alice, path) for path in views}
        # Downgrading the role keeps every read the same.
        self.grant(admin, summary["operator_id"], "site-a", "viewer")
        self.assertEqual({path: self.body(alice, path) for path in views}, before)
        # A new package seen only in site B changes nothing for a site A reader.
        credential = self.issue_agent_credential("site-b")
        context = authenticate_agent_request(provided_token=credential)
        now = datetime.now(timezone.utc).replace(microsecond=0)
        payload = EndpointInventoryRequest.model_validate({
            "schema_version": "oaw.endpoint-inventory.v1", "inventory_batch_id": "batch-site-b-2",
            "observed_at": now.isoformat(), "inventory_mode": "complete", "agent_version": "0.1.0",
            "platform": "linux", "architecture": "amd64",
            "assets": [{"asset_id": "host-b2", "hostname": "host-b2.example.test", "os": "Fictional Linux 1",
                        "platform": "linux", "architecture": "amd64"}]})
        main._run_canonical_inventory_evaluation(
            canonical_collection_id=ingest(endpoint_envelope(payload=payload, context=context,
                                                            received_at=now)).canonical_collection_id)
        self.assertIn("host-b2", {row["asset_id"] for row in self.body(admin, "/control-tower/assets")["assets"]})
        after = {path: self.body(alice, path) for path in views}
        for path in ("/findings", "/components", "/control-tower/assets", "/asset-importance"):
            self.assertEqual(after[path], before[path], path)
        self.assertEqual([row["site_id"] for row in after["/risk/summary"]["sites"]], ["site-a"])
        self.assertEqual({row["site_id"] for row in after["/agents"]["agents"]}, {"site-a"})
        # Adding site B shows both; revoking site A leaves only B.
        self.grant(admin, summary["operator_id"], "site-b", "viewer")
        self.assertEqual({row["site_id"] for row in self.body(alice, "/findings")["items"]}, {"site-a", "site-b"})
        self.revoke(admin, summary["operator_id"], "site-a")
        self.assertEqual({row["site_id"] for row in self.body(alice, "/findings")["items"]}, {"site-b"})
        self.assertEqual({row["site_id"] for row in self.body(alice, "/components")["items"]}, {"site-b"})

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

    # ----- Advisor queries (A1) --------------------------------------------------------

    ADVISOR_QUESTION = "Which vulnerable components and findings need attention?"
    NO_SCOPED_EVIDENCE = ("No evidence was recorded in the selected scope, so this answer cannot confirm or "
                          "rule out any condition.")

    @contextmanager
    def no_provider_transport(self) -> Iterator[list[Any]]:
        """Every provider transport records a call; the Advisor route must use none of them."""

        calls: list[Any] = []

        def record(*args: Any, **kwargs: Any) -> None:
            calls.append((args, kwargs))
            raise AssertionError("provider transport used")

        with patch("app.ai_advisor.local_ai_request", side_effect=record), \
                patch("app.ai_advisor._hosted_provider_opener", side_effect=record), \
                patch("app.ai_advisor._probe_local_provider", side_effect=record):
            yield calls

    def ask(self, principal: Browser, body: dict[str, Any] | None = None, **kwargs: Any) -> Reply:
        sent = {"question": self.ADVISOR_QUESTION, "site_id": "site-a"} if body is None else body
        return principal.call("POST", "/ai/advisor/query", sent, **kwargs)

    def advisor_runs(self) -> list[dict[str, Any]]:
        return self.rows("SELECT run_id, site_id, provider, mode, status, evidence_count FROM ai_advisor_runs "
                         "ORDER BY created_at, run_id")

    def deterministic_state(self) -> dict[str, list[dict[str, Any]]]:
        """Findings, evidence, scores, decisions, verification and work history, to compare around queries."""

        tables = ("findings", "finding_evidence", "finding_resolution_evidence", "finding_evaluation_runs",
                  "asset_risk_scores", "site_risk_scores", "risk_factors", "finding_decisions",
                  "finding_decision_history", "finding_verification_runs", "finding_verification_history",
                  "finding_verification_baselines", "finding_work_items", "finding_work_events",
                  "finding_work_references")
        return {table: self.rows(f"SELECT * FROM {table} ORDER BY 1") for table in tables}

    def stable(self, reply: Reply) -> dict[str, Any]:
        """An answer without its per-run identifier."""

        self.assertEqual(reply.status, 200, reply.body)
        return {key: value for key, value in reply.body.items() if key != "run_id"}

    def seed_unknown_assets(self, assets: dict[str, list[str]], *, now: datetime,
                            first_seen: timedelta = timedelta(hours=1)) -> dict[tuple[str, str], str]:
        """Unknown-asset findings for the named assets of each site; returns the finding ID by (site, asset)."""

        from app.finding_service import evaluate_findings
        from app.finding_store import SqlFindingStore

        for site, asset_ids in assets.items():
            evaluate_findings(
                trigger_type="test", requested_by="unit-test", now=now, store=SqlFindingStore(),
                sites=[{"site_id": site, "name": site}], sensors=[], rule_ids=["unknown-asset"], site_id=site,
                assets=[{"asset_id": asset_id, "site_id": site, "source_agent_id": None, "mac": None,
                         "observed_at": now, "last_seen_at": now, "first_seen_at": now - first_seen,
                         "confidence": 0.9, "metadata": {"category": "unknown"}} for asset_id in asset_ids],
            )
        return {(row["site_id"], row["asset_id"]): row["finding_id"]
                for row in self.rows("SELECT site_id, asset_id, finding_id FROM findings")}

    def test_advisor_refusals_read_nothing_and_use_no_provider(self) -> None:
        self.seed_pipeline()
        admin = self.admin()
        _, alice = self.ready_operator(admin, "alice", site="site-a")
        rita_summary, rita = self.ready_operator(admin, "rita", site="site-a", role="responder")
        _, carol = self.ready_operator(admin, "carol")
        before = self.deterministic_state()
        with self.no_provider_transport() as calls:
            with patch.dict(os.environ, {"OPENASSETWATCH_ADMIN_TOKEN": ""}):
                self.assertRefused(self.ask(self.browser()), 401, "authentication_required")
            with patch.dict(os.environ, {"OPENASSETWATCH_ADMIN_TOKEN": "fixture-admin-token"}):
                header_only = self.ask(self.browser(), headers={"X-OpenAssetWatch-Admin-Token": "fixture-admin-token"})
                self.assertRefused(header_only, 401, "authentication_required")
                self.assertRefused(self.ask(rita, headers={"X-OpenAssetWatch-Admin-Token": "fixture-admin-token"}),
                                   400, "ambiguous_principal")
            self.assertRefused(self.ask(alice), 403, "permission_denied")
            self.assertRefused(self.ask(rita, origin=False), 403, "csrf_failed")
            self.assertRefused(self.ask(rita, csrf=False), 403, "csrf_failed")
            self.assertRefused(self.ask(rita, {"question": self.ADVISOR_QUESTION}), 400, "site_required")
            self.assertRefused(self.ask(admin, {"question": self.ADVISOR_QUESTION}), 400, "site_required")
            foreign = self.ask(rita, {"question": self.ADVISOR_QUESTION, "site_id": "site-b"})
            unknown = self.ask(rita, {"question": self.ADVISOR_QUESTION, "site_id": "nowhere"})
            ungranted = self.ask(carol)
            self.assertRefused(foreign, 404, None)
            for reply in (unknown, ungranted):
                self.assertEqual((reply.status, reply.body), (foreign.status, foreign.body))
                self.assertEqual(reply.header("Cache-Control"), "no-store")
            self.offset = timedelta(minutes=30, seconds=1)
            self.assertRefused(self.ask(rita), 401, "session_expired")
            self.offset = timedelta(0)
            rita = self.browser()
            self.assertEqual(rita.login("rita", CHOSEN).status, 200)
            self.revoke(admin, rita_summary["operator_id"], "site-a")
            self.assertRefused(self.ask(rita), 404, None)
        self.assertEqual(calls, [])
        self.assertEqual(self.advisor_runs(), [])
        self.assertEqual(self.events("advisor-query"), [])
        self.assertEqual(self.deterministic_state(), before)

    def test_an_entitled_responder_gets_in_scope_evidence_and_an_audited_answer(self) -> None:
        self.seed_pipeline()
        admin = self.admin()
        rita_summary, rita = self.ready_operator(admin, "rita", site="site-a", role="responder")
        before = self.deterministic_state()
        environment = {"OPENASSETWATCH_AI_PROVIDER": "openai-compatible", "OPENASSETWATCH_AI_EXTERNAL_ENABLED": "true",
                       "OPENASSETWATCH_AI_BASE_URL": "https://provider.test/v1", "OPENASSETWATCH_AI_MODEL": "fixture"}
        with self.no_provider_transport() as calls, patch.dict(os.environ, environment):
            answer = self.ask(rita)
            administrator = self.ask(admin, {"question": self.ADVISOR_QUESTION, "site_id": "site-b"})
        self.assertEqual(calls, [])
        for reply, site, host in ((answer, "site-a", "host-a"), (administrator, "site-b", "host-b")):
            with self.subTest(site=site):
                self.assertEqual(reply.status, 200, reply.body)
                self.assertEqual(reply.header("Cache-Control"), "no-store")
                body = reply.body
                self.assertTrue(body["evidence"])
                self.assertEqual({item["site_id"] for item in body["evidence"]}, {site})
                self.assertEqual(body["affected_sites"], [site])
                self.assertEqual(body["affected_assets"], [host])
                self.assertEqual((body["provider"], body["mode"], body["advisory_only"]), ("demo", "demo", True))
                other = "host-b" if site == "site-a" else "host-a"
                self.assertNotIn(other, json.dumps(body))
        runs = self.advisor_runs()
        self.assertEqual([(run["run_id"], run["site_id"], run["status"]) for run in runs],
                         [(answer.body["run_id"], "site-a", "completed"),
                          (administrator.body["run_id"], "site-b", "completed")])
        events = self.events("advisor-query")
        self.assertEqual([(event["operator_id"], event["site_id"], event["outcome"]) for event in events],
                         [(rita_summary["operator_id"], "site-a", "succeeded"), (self.admin_id, "site-b", "succeeded")])
        self.assertIn(answer.body["run_id"], events[0]["reason"])
        self.assertEqual(self.deterministic_state(), before)

    def test_duplicate_asset_ids_across_sites_stay_in_the_selected_site(self) -> None:
        packages = self.PIPELINE_SITES["site-a"][1]
        self.seed_pipeline({"site-a": ("shared-host", packages), "site-b": (("shared-host", "b-only"), packages)})
        admin = self.admin()
        _, rita = self.ready_operator(admin, "rita", site="site-a", role="responder")
        first = {(row["site_id"], row["asset_id"]): row["finding_id"] for row in self.rows(
            "SELECT DISTINCT ON (site_id, asset_id) site_id, asset_id, finding_id FROM findings "
            "ORDER BY site_id, asset_id, finding_id")}
        site_a, site_b = first[("site-a", "shared-host")], first[("site-b", "shared-host")]
        with self.no_provider_transport() as calls:
            by_asset = self.ask(rita, {"question": "Explain the evidence for this asset.", "site_id": "site-a",
                                       "asset_id": "shared-host"})
            by_name = self.ask(rita, {"question": "Explain shared-host evidence.", "site_id": "site-a"})
            by_finding = self.ask(rita, {"question": "Why does this finding matter?", "site_id": "site-a",
                                         "finding_id": site_a})
            foreign_finding = self.ask(rita, {"question": "Why?", "site_id": "site-a", "finding_id": site_b})
            missing_finding = self.ask(rita, {"question": "Why?", "site_id": "site-a", "finding_id": "fnd_" + "0" * 32})
            foreign_asset = self.ask(rita, {"question": "Why?", "site_id": "site-a", "asset_id": "b-only"})
            missing_asset = self.ask(rita, {"question": "Why?", "site_id": "site-a", "asset_id": "nowhere-host"})
        self.assertEqual(calls, [])
        for reply in (by_asset, by_name, by_finding):
            body = reply.body
            self.assertEqual(reply.status, 200, body)
            self.assertEqual({item["site_id"] for item in body["evidence"]}, {"site-a"})
            self.assertNotIn(site_b, json.dumps(body))
            self.assertEqual(body["affected_sites"], ["site-a"])
        self.assertEqual(by_finding.body["evidence"][0]["finding_id"], site_a)
        for foreign, missing in ((foreign_finding, missing_finding), (foreign_asset, missing_asset)):
            self.assertRefused(foreign, 404, None)
            self.assertEqual((foreign.status, foreign.body), (missing.status, missing.body))

    def test_a_busy_foreign_site_cannot_displace_the_selected_site(self) -> None:
        from app import main

        now = datetime.now(timezone.utc)
        quiet = self.seed_unknown_assets({"site-a": ["quiet-host"]}, now=now - timedelta(minutes=10),
                                         first_seen=timedelta(days=30))[("site-a", "quiet-host")]
        self.seed_unknown_assets({"site-b": [f"busy-{index:03d}" for index in range(205)]}, now=now)
        # The global snapshot keeps the 200 most urgent and newest open findings: all of them in site B.
        self.assertNotIn(quiet, {item["finding_id"] for item in main.build_read_only_hub_tools().findings})
        admin = self.admin()
        _, rita = self.ready_operator(admin, "rita", site="site-a", role="responder")
        with self.no_provider_transport() as calls:
            reply = self.ask(rita, {"question": "Summarize the findings for this site.", "site_id": "site-a"})
        self.assertEqual(calls, [])
        self.assertEqual(reply.status, 200, reply.body)
        self.assertIn(f"finding:{quiet}", {item["evidence_id"] for item in reply.body["evidence"]})
        self.assertEqual({item["site_id"] for item in reply.body["evidence"]}, {"site-a"})
        self.assertIn("1 finding(s)", reply.body["answer"])

    def test_a_foreign_only_change_leaves_the_answer_unchanged(self) -> None:
        seeded = self.seed_pipeline()
        admin = self.admin()
        _, rita = self.ready_operator(admin, "rita", site="site-a", role="responder")
        questions = (self.ADVISOR_QUESTION, "Summarize this site.", "Explain host-a evidence.",
                     "Which known exploited components need attention?", "What is the kev catalog status?")
        first = {question: self.stable(self.ask(rita, {"question": question, "site_id": "site-a"}))
                 for question in questions}
        site_b_before = self.stable(self.ask(admin, {"question": "Summarize this site.", "site_id": "site-b"}))
        # Foreign-only change: site B gains newer, more urgent findings on new assets.
        self.seed_unknown_assets({"site-b": [f"late-{index}" for index in range(5)]},
                                 now=seeded["now"] + timedelta(minutes=1))
        site_b_after = self.stable(self.ask(admin, {"question": "Summarize this site.", "site_id": "site-b"}))
        self.assertNotEqual(site_b_after["answer"], site_b_before["answer"])
        for question in questions:
            with self.subTest(question=question):
                second = self.stable(self.ask(rita, {"question": question, "site_id": "site-a"}))
                self.assertEqual(second, first[question])

    def test_a_site_without_evidence_states_the_limitation(self) -> None:
        self.seed_pipeline()
        with self.database_engine.begin() as connection:
            connection.execute(text("INSERT INTO sites (site_id, name) VALUES ('site-c', 'Site C')"))
        admin = self.admin()
        _, rita = self.ready_operator(admin, "rita", site="site-c", role="responder")
        reply = self.ask(rita, {"question": self.ADVISOR_QUESTION, "site_id": "site-c"})
        self.assertEqual(reply.status, 200, reply.body)
        self.assertEqual((reply.body["evidence"], reply.body["affected_sites"]), ([], []))
        self.assertLessEqual(reply.body["confidence"], 0.35)
        self.assertIn("No supporting evidence items were available for this answer.", reply.body["warnings"])
        self.assertIn(self.NO_SCOPED_EVIDENCE, reply.body["limitations"])
        self.assertNotIn("host-a", json.dumps(reply.body))

    def test_access_revoked_during_an_answer_withholds_it(self) -> None:
        from app import main

        self.seed_pipeline()
        admin = self.admin()
        rita_summary, rita = self.ready_operator(admin, "rita", site="site-a", role="responder")
        original = main.run_advisor

        def revoke_then_answer(**kwargs: Any) -> Any:
            with self.database_engine.begin() as connection:
                connection.execute(text("DELETE FROM operator_site_grants WHERE operator_id = :id"),
                                   {"id": rita_summary["operator_id"]})
            return original(**kwargs)

        with self.no_provider_transport() as calls, patch("app.main.run_advisor", side_effect=revoke_then_answer):
            reply = self.ask(rita)
        self.assertEqual(calls, [])
        self.assertRefused(reply, 404, None)
        self.assertEqual(reply.body, {"detail": "site not found"})
        self.assertEqual(self.advisor_runs(), [])
        events = self.events("advisor-query")
        self.assertEqual([(event["operator_id"], event["site_id"], event["outcome"]) for event in events],
                         [(rita_summary["operator_id"], "site-a", "refused")])

    def seed_kev_factors(self, sites: dict[str, tuple[Any, Any]] | None = None) -> tuple[dict[str, Any], Any]:
        """The two-site pipeline (``sites`` as for ``seed_pipeline``) plus a KEV catalog that correlates
        with its advisory, so both sites hold current priority factors derived by the production import
        path."""

        import hashlib
        from pathlib import Path

        from app.kev_catalog import canonical_kev_bytes, normalize_cisa_kev_catalog, parse_cisa_kev_bytes
        from app.kev_store import import_kev_catalog

        seeded = self.seed_pipeline(sites)
        fixture = Path(__file__).resolve().parent / "fixtures" / "cisa-kev" / "catalog-v1.json"
        catalog = normalize_cisa_kev_catalog(parse_cisa_kev_bytes(fixture.read_bytes()))
        with self.database_engine.begin() as connection:
            connection.execute(text("INSERT INTO advisory_aliases (advisory_id, alias) "
                                    "SELECT DISTINCT advisory_id, :cve FROM vulnerability_matches"),
                               {"cve": catalog.records[0].cve_id})
            import_kev_catalog(connection, catalog=catalog,
                               checksum=hashlib.sha256(canonical_kev_bytes(catalog)).hexdigest(),
                               imported_at=seeded["now"], catalog_sequence=1, source_digest="c" * 64,
                               provenance={"source": catalog.source.model_dump(mode="json")})
        return seeded, catalog

    def acknowledge_one_finding_per_site(self) -> dict[str, str]:
        """Acknowledge, through the production store, one active finding of each seeded site that
        still leaves the site an active finding. Returns site -> acknowledged finding."""

        from app.finding_service import VULNERABILITY_RULE_IDS
        from app.finding_store import SqlFindingStore

        acknowledged: dict[str, str] = {}
        for site in ("site-a", "site-b"):
            active = self.rows("SELECT finding_id, rule_id FROM findings WHERE site_id = :s AND status = 'active' "
                               "ORDER BY finding_id", s=site)
            candidates = [row["finding_id"] for row in active if row["rule_id"] not in VULNERABILITY_RULE_IDS]
            self.assertTrue(candidates and len(active) >= 2, (site, active))
            finding = SqlFindingStore().acknowledge(candidates[0], actor="postgres-test",
                                                    at=datetime.now(timezone.utc))
            self.assertEqual(finding["status"], "acknowledged", finding)
            acknowledged[site] = candidates[0]
        return acknowledged

    def site_vulnerability_rows(self) -> dict[str, dict[str, set[str]]]:
        """Current matches and priority factors held by each site."""

        held: dict[str, dict[str, set[str]]] = {}
        for row in self.rows("SELECT vm.site_id, vm.match_id, vpf.factor_id FROM vulnerability_matches vm "
                             "LEFT JOIN vulnerability_priority_factors vpf "
                             "ON vpf.match_id = vm.match_id AND vpf.current = TRUE"):
            site = held.setdefault(row["site_id"], {"matches": set(), "factors": set()})
            site["matches"].add(row["match_id"])
            if row["factor_id"]:
                site["factors"].add(row["factor_id"])
        return held

    def executed_vulnerability_reads(self, statements: list[tuple[str, Any]]) -> list[dict[str, Any]]:
        """Each executed read of site vulnerability data, with its bound values and the sites of the rows
        it returns when run again with those values. A row that names no site or match counts as the
        unattributable site ``None``."""

        owner = {row["match_id"]: row["site_id"] for row in self.rows(
            "SELECT match_id, site_id FROM vulnerability_matches")}
        factor_owner = {row["factor_id"]: owner.get(row["match_id"]) for row in self.rows(
            "SELECT factor_id, match_id FROM vulnerability_priority_factors")}
        reads = []
        for statement, parameters in statements:
            if not re.search(r"\b(vulnerability_matches|vulnerability_priority_factors)\b", statement):
                continue
            result = self.execute_again(statement, parameters)
            sites = set()
            for row in result:
                if "site_id" in row:
                    sites.add(row["site_id"])
                elif "match_id" in row:
                    sites.add(owner.get(row["match_id"]))
                elif "factor_id" in row:
                    sites.add(factor_owner.get(row["factor_id"]))
                else:
                    sites.add(None)
            bound = parameters if isinstance(parameters, dict) else {}
            site_keys = [key for key, value in bound.items() if "site" in key and value]
            # The same statement with its site values pointed at a site that does not exist: a read that
            # really filters on the bound site returns something different. Array-bound site values
            # (authorized site lists) are replaced by an array.
            absent = {key: ["site-absent"] if isinstance(bound[key], (list, tuple)) else "site-absent"
                      for key in site_keys}
            elsewhere = self.execute_again(statement, {**bound, **absent})
            site_values = {
                str(value)
                for key in site_keys
                for value in (bound[key] if isinstance(bound[key], (list, tuple)) else [bound[key]])
            }
            finding_values = sorted({
                str(item)
                for key, value in bound.items() if key.startswith("finding_id") and value
                for item in (value if isinstance(value, (list, tuple)) else [value])
            })
            reads.append({
                "statement": " ".join(statement.split()),
                "parameters": bound,
                "site_values": sorted(site_values),
                "match_values": sorted({
                    str(item)
                    for key, value in bound.items() if key.startswith("match_id")
                    for item in (value if isinstance(value, (list, tuple)) else [value])
                }),
                "finding_values": finding_values,
                # The site that owns each bound finding, read from the findings table (None: no such finding).
                "finding_sites": {value: self.finding_owner(value) for value in finding_values},
                "correlation": (self.finding_correlation_probe(statement, parameters, finding_values[0])
                                if len(finding_values) == 1 and not site_keys else None),
                "result_sites": sites,
                "row_count": len(result),
                "result": result,
                "site_value_filters": bool(site_keys) and elsewhere != result,
            })
        return reads

    def finding_owner(self, finding_id: str) -> str | None:
        rows = self.rows("SELECT site_id FROM findings WHERE finding_id = :f", f=finding_id)
        return rows[0]["site_id"] if rows else None

    def finding_correlation_probe(self, statement: str, parameters: Any, finding_id: str) -> dict[str, Any] | None:
        """Prove a finding-keyed read's vulnerability-match EXISTS is correlated to the finding's own site.

        The probe runs the captured statement with admission enforced: a laboratory binding
        (``lab_scope``) would satisfy the admission disjunction before the EXISTS is reached, so it is
        bound false, every completed import is admitted (a foreign match is then never excluded by
        admission, only by correlation) and the mixed-history ordering is set aside. In one rolled-back
        transaction the statement runs as so bound (control), then again after the finding's
        vulnerability-match evidence is re-bound to a match of the same advisory held by another site on
        an asset with the finding's own asset ID (a foreign binding), and then once more to a match of
        the same advisory held by the same site on a different asset (an other-asset binding). Asset
        identity is (site_id, asset_id), so the same asset ID may name a different asset at another site.
        A read correlated on the owning site and asset loses the finding under both; an EXISTS correlated
        on the asset ID alone still returns it under the foreign binding, and one correlated on the site
        alone still returns it under the other-asset binding. None when the finding has no
        vulnerability-match evidence or no such foreign match exists to bind (the probe then proves
        nothing and the read is not accepted). The other-asset binding is ``None`` when the site holds no
        such match; the read is then not accepted either."""

        enforced = dict(parameters) if isinstance(parameters, dict) else {}
        if "lab_scope" in enforced:
            enforced.update(lab_scope=False, mixed_history=False, operational_imports=[
                row["import_id"] for row in self.rows(
                    "SELECT import_id FROM advisory_catalog_imports WHERE status = 'completed'")])
        raw = self.database_engine.raw_connection()
        try:
            cursor = raw.cursor()
            cursor.execute(statement, enforced)
            control = len(cursor.fetchall())
            cursor.execute(
                "SELECT f.site_id, fe.evidence_ref, f.asset_id, vm.advisory_id FROM findings f "
                "JOIN finding_evidence fe "
                "ON fe.finding_id = f.finding_id AND fe.evidence_type = 'vulnerability-match' "
                "JOIN vulnerability_matches vm ON vm.match_id = fe.evidence_ref "
                "WHERE f.finding_id = %(f)s", {"f": finding_id})
            own = cursor.fetchall()
            if not own:
                return None
            owner, _, finding_asset, advisory = own[0]
            # A same-site match of the same advisory on a different asset, read before any re-binding.
            cursor.execute("SELECT match_id, site_id, asset_id FROM vulnerability_matches "
                           "WHERE site_id = %(s)s AND asset_id <> %(a)s AND advisory_id = %(v)s "
                           "ORDER BY match_id LIMIT 1", {"s": owner, "a": finding_asset, "v": advisory})
            other_asset = cursor.fetchone()
            # Another site's match of the same advisory on an asset with the finding's own asset ID:
            # only the site term of the correlation can exclude it.
            cursor.execute("SELECT match_id, site_id, asset_id, advisory_id FROM vulnerability_matches "
                           "WHERE site_id <> %(s)s AND asset_id = %(a)s AND advisory_id = %(v)s "
                           "ORDER BY match_id LIMIT 1", {"s": owner, "a": finding_asset, "v": advisory})
            foreign = cursor.fetchone()
            if foreign is None:
                return None
            cursor.execute("UPDATE finding_evidence SET evidence_ref = %(m)s "
                           "WHERE finding_id = %(f)s AND evidence_type = 'vulnerability-match'",
                           {"m": foreign[0], "f": finding_id})
            cursor.execute(statement, enforced)
            rebound = len(cursor.fetchall())
            other_asset_binding = None
            if other_asset is not None:
                cursor.execute("UPDATE finding_evidence SET evidence_ref = %(m)s "
                               "WHERE finding_id = %(f)s AND evidence_type = 'vulnerability-match'",
                               {"m": other_asset[0], "f": finding_id})
                cursor.execute(statement, enforced)
                other_asset_binding = {"match_id": other_asset[0], "match_site": other_asset[1],
                                       "match_asset": other_asset[2], "finding_asset": finding_asset,
                                       "rows": len(cursor.fetchall())}
            return {"owner": owner, "admission_enforced": enforced.get("lab_scope") is not True,
                    "control_rows": control, "foreign_binding_rows": rebound,
                    "foreign_binding": {"match_id": foreign[0], "match_site": foreign[1],
                                        "match_asset": foreign[2], "match_advisory": foreign[3],
                                        "finding_asset": finding_asset, "finding_advisory": advisory},
                    "other_asset_binding": other_asset_binding}
        finally:
            raw.rollback()
            raw.close()

    @staticmethod
    def read_violations(read: dict[str, Any], site: str, matches: set[str]) -> list[str]:
        """Why a captured read is not proven restricted to ``site`` (empty when it is)."""

        problems: list[str] = []
        if not read["statement"].lstrip().upper().startswith(("SELECT", "WITH")):
            problems.append("not a read")
        # The read is restricted by a bound value: the site itself, match identifiers of the site, or
        # finding identifiers owned by the site.
        if not (read["site_values"] or read["match_values"] or read["finding_values"]):
            problems.append("no bound site, match or finding value")
        if not set(read["site_values"]) <= {site}:
            problems.append("bound site value outside the authorized site")
        if not set(read["match_values"]) <= matches:
            problems.append("bound match value outside the authorized site")
        if any(owner != site for owner in read["finding_sites"].values()):
            problems.append("bound finding is not owned by the authorized site")
        if read["finding_values"] and not read["site_values"] and not read["match_values"]:
            # Keyed only by a finding: the vulnerability-match EXISTS must be correlated to that
            # finding's own site, proven by the foreign-binding probe under enforced admission.
            probe = read["correlation"]
            if probe is None:
                problems.append("finding-keyed read has no correlation proof")
            elif not probe["admission_enforced"]:
                problems.append("finding-keyed read without enforced admission cannot prove correlation")
            elif probe["owner"] != site or probe["control_rows"] < 1 or probe["control_rows"] != read["row_count"]:
                problems.append("finding-keyed read control does not match the observed read")
            elif (probe["foreign_binding"]["match_site"] == probe["owner"]
                  or probe["foreign_binding"]["match_asset"] != probe["foreign_binding"]["finding_asset"]
                  or probe["foreign_binding"]["match_advisory"] != probe["foreign_binding"]["finding_advisory"]):
                problems.append("foreign binding is not a different-site same-asset-ID match of the advisory")
            elif probe["foreign_binding_rows"] != 0:
                problems.append("vulnerability-match EXISTS is not correlated to the owning site")
            elif probe["other_asset_binding"] is None:
                problems.append("finding-keyed read has no same-site other-asset correlation proof")
            elif (probe["other_asset_binding"]["match_site"] != probe["owner"]
                  or probe["other_asset_binding"]["match_asset"] == probe["other_asset_binding"]["finding_asset"]):
                problems.append("other-asset binding is not a same-site different-asset match")
            elif probe["other_asset_binding"]["rows"] != 0:
                problems.append("vulnerability-match EXISTS is not correlated to the owning asset")
        # Run again with the same bound values, every row is attributable to the site; a row that names
        # no site or match (an aggregate) is accepted only when the bound site value filters it.
        if not (read["result_sites"] - {None}) <= {site}:
            problems.append("returned rows attributable to another site")
        if None in read["result_sites"] and not (read["site_values"] == [site] and read["site_value_filters"]):
            problems.append("unattributable aggregate not filtered by the bound site")
        return problems

    def execute_again(self, statement: str, parameters: Any) -> list[dict[str, Any]]:
        raw = self.database_engine.raw_connection()
        try:
            cursor = raw.cursor()
            cursor.execute(statement, parameters)
            columns = [column[0] for column in cursor.description]
            return [dict(zip(columns, row)) for row in cursor.fetchall()]
        finally:
            raw.rollback()
            raw.close()

    def assert_reads_restricted_to(self, reads: list[dict[str, Any]], site: str,
                                   matches: set[str]) -> None:
        self.assertTrue(reads, "no vulnerability read was executed")
        for read in reads:
            with self.subTest(statement=read["statement"][:160]):
                self.assertEqual(self.read_violations(read, site, matches), [], read)

    def assert_harness_rejects(self, statement: str, parameters: Any, site: str, matches: set[str],
                               expected: str) -> None:
        """An adversarial variant of a captured read must be refused by the same observation."""

        (read,) = self.executed_vulnerability_reads([(statement, parameters)])
        self.assertIn(expected, self.read_violations(read, site, matches), read)

    def test_kev_reads_on_an_operator_request_are_restricted_to_the_authorized_site(self) -> None:
        from sqlalchemy import event

        from app import main

        _, catalog = self.seed_kev_factors()
        held = self.site_vulnerability_rows()
        # Both sites hold distinct, nonempty matches and current KEV factors.
        for site in ("site-a", "site-b"):
            self.assertTrue(held[site]["matches"], site)
            self.assertTrue(held[site]["factors"], site)
        self.assertFalse(held["site-a"]["matches"] & held["site-b"]["matches"])
        self.assertFalse(held["site-a"]["factors"] & held["site-b"]["factors"])
        # The advisor counts open findings per status. Each site holds an acknowledged finding, so the
        # acknowledged count is positive for site-a and a read that ignored its bound site would differ.
        acknowledged = self.acknowledge_one_finding_per_site()
        admin = self.admin()
        _, rita = self.ready_operator(admin, "rita", site="site-a", role="responder")
        statements: list[tuple[str, Any]] = []

        def record(_connection: Any, _cursor: Any, statement: str, parameters: Any, *_: Any) -> None:
            statements.append((statement, dict(parameters) if isinstance(parameters, dict) else parameters))

        event.listen(self.database_engine, "before_cursor_execute", record)
        try:
            with self.no_provider_transport() as calls:
                reply = self.ask(rita, {"question": "Which known exploited components need attention? "
                                                    "What is the kev catalog status?", "site_id": "site-a"})
        finally:
            event.remove(self.database_engine, "before_cursor_execute", record)
        self.assertEqual(calls, [])
        self.assertEqual(reply.status, 200, reply.body)
        reads = self.executed_vulnerability_reads(statements)
        self.assert_reads_restricted_to(reads, "site-a", held["site-a"]["matches"])
        # Each per-status open-finding count is positive and filtered by its bound site.
        counts = {read["parameters"].get("status"): read for read in reads
                  if read["statement"].startswith("SELECT COUNT(*) FROM findings WHERE site_id = %(site_id)s")}
        self.assertEqual(set(counts), {"active", "acknowledged"}, list(counts))
        for status, read in counts.items():
            with self.subTest(count=status):
                self.assertGreaterEqual(read["result"][0]["count"], 1, read)
                self.assertTrue(read["site_value_filters"], read)
        # Adversarial: the same acknowledged count without its site restrictions reads site-b's
        # acknowledged finding too, and the observation refuses it.
        count = counts["acknowledged"]
        cross_site = count["statement"].replace("site_id = %(site_id)s AND ", "", 1).replace(
            " AND site_id = ANY(CAST(%(authorized_sites)s AS text[]))", "", 1)
        self.assertNotEqual(cross_site, count["statement"])
        self.assertNotIn("%(site_id)s", cross_site)
        self.assertGreater(self.execute_again(cross_site, count["parameters"])[0]["count"],
                           count["result"][0]["count"])
        self.assertIn("site-b", {self.finding_owner(value) for value in acknowledged.values()})
        self.assert_harness_rejects(cross_site, count["parameters"], "site-a", held["site-a"]["matches"],
                                    "unattributable aggregate not filtered by the bound site")
        # Site A's own matches and factors were read; none of site B's.
        self.assertTrue(any(read["row_count"] and "vulnerability_priority_factors" in read["statement"]
                            for read in reads))
        self.assertTrue(any(read["row_count"] and read["site_values"] == ["site-a"] for read in reads))
        flat = [" ".join(statement.split()) for statement, _ in statements]
        # No catalog-wide count is read. A site-restricted vulnerability read (verified above) joins the
        # active catalog for its own matches' KEV evidence in one snapshot; its window count is of its rows.
        site_reads = {" ".join(read["statement"].split()) for read in reads}
        self.assertEqual([s for s in flat if "FROM kev_catalog_imports" in s and "COUNT(" in s
                          and s not in site_reads], [])
        self.assertNotIn("site-b", json.dumps(reply.body))
        self.assertNotIn("host-b", json.dumps(reply.body))
        # Permitted catalog freshness is kept; catalog-wide counts and import identity are not.
        status = main.build_site_advisor_tools("site-a", administrator=False).run("kev_catalog_status")
        self.assertEqual(status["catalog_version"], catalog.catalog_version)
        self.assertNotIn(status["freshness"], {None, "unavailable"})
        for withheld in ("catalog_import_id", "payload_sha256", "current_factor_count", "current_match_count"):
            self.assertIsNone(status[withheld], withheld)
        evidence = {"reads": [{**{key: value for key, value in read.items() if key != "result"},
                               "result_sites": sorted(str(s) for s in read["result_sites"])} for read in reads],
                    "site_a": {key: len(value) for key, value in held["site-a"].items()},
                    "site_b": {key: len(value) for key, value in held["site-b"].items()}}
        target = os.environ.get("OPENASSETWATCH_A1_SQL_EVIDENCE")
        if target:
            with open(target, "w", encoding="utf-8") as handle:
                json.dump(evidence, handle, indent=2, default=str)

    def test_critical_exposure_reads_no_foreign_site_factors(self) -> None:
        """Both sites hold KEV factors; a site-a critical exposure read touches none of site-b's data."""

        from sqlalchemy import event

        # Site A holds the same packages on two assets, so a same-site different-asset match exists. Site B
        # holds its own asset plus distinct assets that reuse site A's asset IDs with the same packages:
        # asset identity is (site_id, asset_id), so a foreign match of the same advisory and asset ID exists.
        _, catalog = self.seed_kev_factors(sites={
            "site-a": (("host-a", "host-a2"), self.PIPELINE_SITES["site-a"][1]),
            "site-b": (("host-b", "host-a", "host-a2"), self.PIPELINE_SITES["site-a"][1])})
        held = self.site_vulnerability_rows()
        for site in ("site-a", "site-b"):
            self.assertTrue(held[site]["factors"], site)
        self.assertFalse(held["site-a"]["matches"] & held["site-b"]["matches"])
        pairs = {site: {(row["asset_id"], row["advisory_id"]) for row in self.rows(
            "SELECT DISTINCT asset_id, advisory_id FROM vulnerability_matches WHERE site_id = :s", s=site)}
            for site in ("site-a", "site-b")}
        self.assertEqual({asset for asset, _ in pairs["site-a"]}, {"host-a", "host-a2"})
        self.assertEqual({asset for asset, _ in pairs["site-b"]}, {"host-a", "host-a2", "host-b"})
        self.assertTrue(pairs["site-a"] and pairs["site-a"] <= pairs["site-b"], pairs)
        admin = self.admin()
        _, alice = self.ready_operator(admin, "alice", site="site-a")
        statements: list[tuple[str, Any]] = []

        def record(_connection: Any, _cursor: Any, statement: str, parameters: Any, *_: Any) -> None:
            statements.append((statement, dict(parameters) if isinstance(parameters, dict) else parameters))

        event.listen(self.database_engine, "before_cursor_execute", record)
        try:
            listing = self.body(alice, "/critical-exposures?site_id=site-a")
            self.assertGreaterEqual(listing["total"], 1, listing)
            detail = self.body(alice, f"/critical-exposures/{listing['items'][0]['finding_id']}")
        finally:
            event.remove(self.database_engine, "before_cursor_execute", record)
        self.assertEqual(detail["exploitation"]["active"]["state"], "reported-in-kev")
        self.assertEqual(detail["exploitation"]["active"]["catalog_version"], catalog.catalog_version)
        self.assertEqual(detail["temporal"]["inputs"]["exploitation"]["version"], catalog.catalog_version)
        reads = self.executed_vulnerability_reads(statements)
        self.assert_reads_restricted_to(reads, "site-a", held["site-a"]["matches"])
        # Finding-keyed reads were accepted only on ownership plus the foreign-binding correlation proof.
        keyed = [read for read in reads if read["finding_values"] and not read["site_values"]
                 and not read["match_values"]]
        self.assertTrue(keyed, "no finding-keyed vulnerability read was observed")
        for read in keyed:
            self.assertEqual(set(read["finding_sites"].values()), {"site-a"}, read)
            self.assertEqual((read["correlation"]["control_rows"], read["correlation"]["foreign_binding_rows"]),
                             (read["row_count"], 0), read)
            # The foreign binding was site B's match of the same advisory on the same asset ID, and the
            # finding was lost: the site term, not the asset term, excluded it.
            foreign_binding = read["correlation"]["foreign_binding"]
            self.assertEqual(foreign_binding["match_site"], "site-b", read)
            self.assertEqual(foreign_binding["match_asset"], foreign_binding["finding_asset"], read)
            self.assertEqual(foreign_binding["match_advisory"], foreign_binding["finding_advisory"], read)
            self.assertNotIn(foreign_binding["match_id"], held["site-a"]["matches"], read)
            # The same-site different-asset match existed and was re-bound, then the finding was lost.
            other = read["correlation"]["other_asset_binding"]
            self.assertIsNotNone(other, read)
            self.assertEqual(other["match_site"], "site-a", read)
            self.assertEqual(self.finding_owner(read["finding_values"][0]), other["match_site"], read)
            self.assertNotEqual(other["match_asset"], other["finding_asset"], read)
            self.assertEqual(other["rows"], 0, read)
        # Adversarial: the same read bound to site-b's finding, and the same read with its
        # vulnerability-match EXISTS no longer correlated to the finding's site and asset.
        probe = keyed[0]
        (foreign,) = self.rows("SELECT finding_id FROM findings WHERE site_id = 'site-b' "
                               "AND rule_id = 'vulnerable-component' AND status = 'active' "
                               "ORDER BY finding_id LIMIT 1")
        self.assert_harness_rejects(probe["statement"], {**probe["parameters"], "finding_id": foreign["finding_id"]},
                                    "site-a", held["site-a"]["matches"],
                                    "bound finding is not owned by the authorized site")
        uncorrelated = re.sub(r"vm\.site_id = (\w+)\.site_id AND vm\.asset_id = \1\.asset_id AND ", "",
                              probe["statement"], count=1)
        self.assertNotEqual(uncorrelated, probe["statement"])
        self.assert_harness_rejects(uncorrelated, probe["parameters"], "site-a", held["site-a"]["matches"],
                                    "vulnerability-match EXISTS is not correlated to the owning site")
        # Adversarial: the EXISTS still correlated to the finding's asset but not its site. Asset identity
        # is (site_id, asset_id), so only a foreign match with the same asset ID and advisory exposes it.
        asset_only = re.sub(r"vm\.site_id = (\w+)\.site_id AND (vm\.asset_id = \1\.asset_id) AND ", r"\2 AND ",
                            probe["statement"], count=1)
        self.assertNotEqual(asset_only, probe["statement"])
        self.assertNotIn("vm.site_id = ", asset_only)
        self.assertRegex(asset_only, r"vm\.asset_id = \w+\.asset_id AND ")
        self.assert_harness_rejects(asset_only, probe["parameters"], "site-a", held["site-a"]["matches"],
                                    "vulnerability-match EXISTS is not correlated to the owning site")
        # Adversarial: the EXISTS still correlated to the finding's site but not its asset.
        site_only = re.sub(r"(vm\.site_id = (\w+)\.site_id) AND vm\.asset_id = \2\.asset_id AND ", r"\1 AND ",
                           probe["statement"], count=1)
        self.assertNotEqual(site_only, probe["statement"])
        self.assertIn("vm.site_id = ", site_only)
        self.assert_harness_rejects(site_only, probe["parameters"], "site-a", held["site-a"]["matches"],
                                    "vulnerability-match EXISTS is not correlated to the owning asset")
        flat = [" ".join(statement.split()) for statement, _ in statements]
        # Membership is one catalog-only statement per projection; it never touches site data.
        membership = [s for s in flat if "FROM kev_catalog_imports kci" in s and "kev_records kr" in s]
        # Site reads that derive their own matches' KEV evidence in the same snapshot are restricted to the
        # site (verified above); every other membership statement is catalog-only, one per projection.
        site_reads = {" ".join(read["statement"].split()) for read in reads}
        catalog_only = [s for s in membership if s not in site_reads]
        self.assertEqual(len(catalog_only), 2, catalog_only)
        for statement in catalog_only:
            self.assertNotRegex(statement, r"vulnerability_(priority_factors|matches)|control_tower_assets")
        self.assertEqual([s for s in flat if "FROM kev_records kr WHERE kr.active = TRUE" in s], [])
        self.assertNotIn("site-b", json.dumps([listing, detail]))

    # ------------------------------------------------------ critical exposure

    GIT_PUBLISHER = "The Git Development Community"

    @staticmethod
    def synthetic_git_catalog(affected: list[dict[str, Any]] | None = None, *, aliases: list[str] | None = None,
                              catalog_version: str = "controlled-git-2026.1",
                              modified_at: str = "2026-12-01T00:00:00Z", cvss: float = 9.1):
        """Controlled synthetic advisory for git-scm/git. It is not a real vulnerability."""

        from app.advisory_catalog import parse_catalog_bytes

        return parse_catalog_bytes(json.dumps({
            "schema_version": "oaw.advisory-catalog.v1", "catalog_version": catalog_version,
            "source": {"name": "OpenAssetWatch Controlled Fixture", "version": "2026.1", "license": "Apache-2.0",
                       "provenance": "Controlled synthetic record for critical exposure tests; not a real advisory."},
            "generated_at": "2026-12-01T00:00:00Z",
            "advisories": [{
                "id": "OAW-SYNTHETIC-2099-0001", "aliases": aliases or [],
                "title": "Controlled synthetic advisory (not a real vulnerability)",
                "summary": "Fictional range used only to exercise critical exposure decisions.",
                "severity": "critical", "cvss": cvss, "known_exploited": False,
                "published_at": "2026-11-01T00:00:00Z", "modified_at": modified_at,
                "affected": affected or [{"ecosystem": "generic", "name": "git", "vendor": "git-scm",
                                          "ranges": [{"introduced": "2.0.0", "introduced_inclusive": True,
                                                      "fixed": "2.49.1", "fixed_inclusive": False}],
                                          "fixed_versions": ["2.49.1"]}],
                "references": [{"type": "advisory",
                                "url": "https://advisories.example.invalid/OAW-SYNTHETIC-2099-0001"}],
            }],
        }).encode("utf-8"))

    def write_product_mappings(self, directory: str, *, status: str = "reviewed", revision: int = 1) -> str:
        path = os.path.join(directory, "product-mappings.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"schema_version": "oaw.product-mappings.v1", "catalog_version": f"controlled-r{revision}",
                       "mappings": [{
                           "mapping_id": "pmap-git-for-windows", "revision": revision, "status": status,
                           "observed": {"ecosystem": "generic", "publisher": self.GIT_PUBLISHER, "name": "Git",
                                        "platforms": ["windows"], "architectures": []},
                           "canonical": {"vendor": "git-scm", "product": "git"},
                           "source": "Controlled fixture: Windows uninstall registry publisher and display name.",
                           "reviewer_basis": "Publisher and display name reviewed against installer metadata.",
                           "reviewed_at": "2026-12-08T00:00:00Z"}]}, handle)
        return path

    def ingest_windows_software(self, site: str, now: datetime,
                                assets: dict[str, tuple[str, str]]) -> None:
        """Windows uninstall-registry inventory, one Git record per asset, through the production write path."""

        from app import main
        from app.canonical_ingestion import endpoint_envelope, ingest
        from app.endpoint_agent_contracts import EndpointInventoryRequest
        from app.endpoint_agent_identity import authenticate_agent_request

        context = authenticate_agent_request(provided_token=self.issue_agent_credential(site, platform="windows"))
        # Kept so a later inventory can come from the same authenticated source.
        self.windows_agent_context = context
        for index, (asset_name, (publisher, version)) in enumerate(sorted(assets.items())):
            payload = EndpointInventoryRequest.model_validate({
                "schema_version": "oaw.endpoint-inventory.v1", "inventory_batch_id": f"win-{site}-{index}",
                "observed_at": now.isoformat(), "inventory_mode": "complete", "agent_version": "0.1.0",
                "platform": "windows", "architecture": "amd64",
                "software_sources": [{"source_id": "windows-uninstall-64", "platform": "windows",
                                      "status": "complete", "observed_at": now.isoformat(), "record_count": 1,
                                      "truncated": False, "limitations": ["machine-scope-only"]}],
                "assets": [{"asset_id": asset_name, "hostname": f"{asset_name}.example.test",
                            "os": "Fictional Windows 1", "platform": "windows", "architecture": "amd64",
                            "components": [{"component_type": "application", "ecosystem": "generic",
                                            "name": "Git", "version": version, "vendor": publisher,
                                            "package_manager": "windows-registry", "install_scope": "system",
                                            "collection_source_id": "windows-uninstall-64",
                                            "source_record_id": "Git_is1",
                                            "evidence_method": "windows-uninstall-registry",
                                            "observed_at": now.isoformat(), "confidence": 0.9}]}]})
            acknowledgement = ingest(endpoint_envelope(payload=payload, context=context, received_at=now))
            main._run_canonical_inventory_evaluation(canonical_collection_id=acknowledgement.canonical_collection_id)

    def reviewed_git_site(self, now: datetime, assets: dict[str, tuple[str, str]],
                          affected: list[dict[str, Any]] | None = None) -> str:
        """Reviewed Git mapping, the synthetic advisory and Windows Git on site-a; returns the mapping directory."""

        import tempfile

        from app.advisory_store import SqlAdvisoryStore

        directory = tempfile.mkdtemp(prefix="oaw-product-mappings-")
        self.addCleanup(lambda: [os.remove(os.path.join(directory, name)) for name in os.listdir(directory)]
                        and os.rmdir(directory))
        environment = patch.dict(os.environ, {
            "OPENASSETWATCH_PRODUCT_MAPPINGS_PATH": self.write_product_mappings(directory)})
        environment.start()
        self.addCleanup(environment.stop)
        catalog, checksum = self.synthetic_git_catalog(affected)
        SqlAdvisoryStore().import_catalog(catalog=catalog, checksum=checksum, imported_at=now)
        self.ingest_windows_software("site-a", now, assets)
        return directory

    def test_multi_entry_advisory_criteria_do_not_follow_the_entry_the_outcome_chose(self) -> None:
        """Entries for other platforms and products: the real matcher's winning entry changes with the
        outcome, the blinded criteria do not."""

        from app.vulnerability_service import evaluate_vulnerabilities
        from app.vulnerability_store import SqlVulnerabilityStore

        def entry(platforms: list[str], fixed: str, *, vendor: str = "git-scm", name: str = "git") -> dict[str, Any]:
            return {"ecosystem": "generic", "name": name, "vendor": vendor, "platforms": platforms,
                    "ranges": [{"introduced": "2.0.0", "introduced_inclusive": True, "fixed": fixed,
                                "fixed_inclusive": False}], "fixed_versions": [fixed]}

        affected = [entry(["windows"], "2.49.1"), entry(["linux"], "2.48.9"), entry(["darwin"], "2.48.8"),
                    entry(["freebsd"], "2.48.7"), entry([], "9.9.9", vendor="other-vendor", name="git-helper")]
        now = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=5)
        directory = self.reviewed_git_site(now, {"host-win-a": (self.GIT_PUBLISHER, "2.49.0")}, affected)
        admin = self.admin()
        _, rita = self.ready_operator(admin, "rita", site="site-a", role="responder")
        expected = {"state": "declared", "exact_versions": [], "fixed_versions": ["2.49.1"],
                    "ranges": [">=2.0.0, <2.49.1"], "complete": True}

        def current() -> tuple[dict[str, Any], dict[str, Any]]:
            match = SqlVulnerabilityStore().list_matches(site_id="site-a", limit=10)["items"][0]
            item = next(entry for entry in self.body(rita, "/critical-exposures?site_id=site-a")["items"]
                        if entry["applicability"]["match_id"] == match["match_id"])
            return match, self.body(rita, f"/critical-exposures/{item['finding_id']}/evaluation-packet?blinded=true")

        affected_match, affected_packet = current()
        self.assertEqual(affected_match["match_status"], "affected")
        self.write_product_mappings(directory, status="withdrawn", revision=2)
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        uncertain_match, uncertain_packet = current()
        self.assertEqual(uncertain_match["match_status"], "identity-uncertain")
        # The matcher's choice of entry follows the outcome ...
        self.assertNotEqual(uncertain_match["affected_id"], affected_match["affected_id"])
        # ... the declared criteria and the blinded field presence do not.
        for packet in (affected_packet, uncertain_packet):
            serialized = json.dumps(packet)
            for foreign in ("2.48.9", "2.48.8", "2.48.7", "9.9.9", "git-helper"):
                self.assertNotIn(foreign, serialized)
        self.assertEqual(uncertain_packet["applicability"]["version_criteria"],
                         affected_packet["applicability"]["version_criteria"])
        self.assertEqual(affected_packet["applicability"]["version_criteria"], expected)

        def presence(value: Any, prefix: str = "") -> set[str]:
            if isinstance(value, dict):
                return {path for key, item in value.items() for path in presence(item, f"{prefix}.{key}")}
            return {prefix} if value not in (None, [], "") else set()

        ignored = {".content_digest", ".software.identity_state", ".software.canonical_product"}
        self.assertEqual(presence(affected_packet) - ignored, presence(uncertain_packet) - ignored)

    def test_advisor_context_is_identical_for_ordinary_and_operator_critical_kev_assets(self) -> None:
        """Paired KEV-linked assets: the critical-asset rule changes the band, and nothing else the Advisor sees."""

        from pathlib import Path

        from app import ai_advisor, main
        from app.asset_importance_store import SqlAssetImportanceStore
        from app.finding_service import evaluate_findings
        from app.kev_catalog import canonical_kev_bytes, normalize_cisa_kev_catalog, parse_cisa_kev_bytes
        from app.kev_store import import_kev_catalog

        now = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=5)
        self.reviewed_git_site(now, {"host-ordinary": (self.GIT_PUBLISHER, "2.49.0"),
                                     "host-critical": (self.GIT_PUBLISHER, "2.49.0")})
        fixture = Path(__file__).resolve().parent / "fixtures" / "cisa-kev" / "catalog-v1.json"
        catalog = normalize_cisa_kev_catalog(parse_cisa_kev_bytes(fixture.read_bytes()))
        with self.database_engine.begin() as connection:
            connection.execute(text("INSERT INTO advisory_aliases (advisory_id, alias) "
                                    "SELECT DISTINCT advisory_id, :cve FROM vulnerability_matches"),
                               {"cve": catalog.records[0].cve_id})
            import_kev_catalog(connection, catalog=catalog,
                               checksum=hashlib.sha256(canonical_kev_bytes(catalog)).hexdigest(),
                               imported_at=now, catalog_sequence=1, source_digest="c" * 64,
                               provenance={"source": catalog.source.model_dump(mode="json")})
        evaluate_findings(trigger_type="manual", requested_by="fixture", site_id="site-a")
        SqlAssetImportanceStore().assign("site-a", "host-critical", importance="critical", reason="fixture",
                                         actor="fixture", expected_revision=None, at=datetime.now(timezone.utc))
        self.assertEqual(main._reevaluate_asset_decisions(site_id="site-a", asset_id="host-critical",
                                                          actor="fixture"), "completed")
        rules = {row["asset_id"]: row["decision_rule_id"] for row in self.rows(
            "SELECT f.asset_id, d.decision_rule_id FROM finding_decisions d "
            "JOIN findings f ON f.finding_id = d.finding_id "
            "WHERE f.site_id = 'site-a' AND f.rule_id = 'vulnerable-component'")}
        self.assertEqual(rules, {"host-ordinary": "vulnerability-known-exploited",
                                 "host-critical": "vulnerability-known-exploited-critical-asset"})

        admin = self.admin()
        _, rita = self.ready_operator(admin, "rita", site="site-a", role="responder")
        items = {item["asset_id"]: item for item in self.body(rita, "/critical-exposures?site_id=site-a")["items"]}
        self.assertEqual(set(items), {"host-ordinary", "host-critical"})
        for item in items.values():
            self.assertEqual(item["exploitation"]["active"]["state"], "reported-in-kev")

        captured: list[dict[str, Any]] = []
        generate = ai_advisor.DeterministicDemoProvider.generate

        def recording(provider: Any, *, question: str, context: dict[str, Any]) -> Any:
            captured.append(json.loads(json.dumps(context, default=str)))
            return generate(provider, question=question, context=context)

        replies: dict[str, Any] = {}
        with patch.object(ai_advisor.DeterministicDemoProvider, "generate", recording):
            for asset_id, item in sorted(items.items()):
                reply = self.ask(rita, {"question": "Why does this finding matter?", "site_id": "site-a",
                                        "finding_id": item["finding_id"]})
                self.assertEqual(reply.status, 200, reply.body)
                replies[asset_id] = {"context": captured[-1], "reply": reply.body}
        self.assertEqual(len(captured), 2)

        def normalized(asset_id: str) -> str:
            item = items[asset_id]
            serialized = json.dumps(replies[asset_id], sort_keys=True)
            # Legitimately visible facts that differ by asset: identifiers, host names, times and the band.
            for value, placeholder in ((item["finding_id"], "<finding>"),
                                       (item["applicability"]["match_id"], "<match>"),
                                       (item["software"]["component_id"], "<component>"), (asset_id, "<asset>")):
                serialized = serialized.replace(value, placeholder)
            for value in item["software"]["observation_evidence_ids"]:
                serialized = serialized.replace(value, "<observation>")
            band, urgency = item["decision"]["action_band"], item["decision"]["urgency"]
            serialized = serialized.replace(f"ACTION_BAND_{band.upper().replace('-', '_')}", "<band-code>")
            serialized = re.sub(rf"\b{re.escape(band)}\b", "<band>", serialized)
            serialized = re.sub(rf"\b{re.escape(urgency)}\b", "<urgency>", serialized)
            serialized = re.sub(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(\+00:00|Z)?", "<time>", serialized)
            # Other server-issued identifiers (evidence, runs) are per asset by construction.
            serialized = re.sub(r"\b[a-z]{2,8}_[0-9a-f]{16,64}\b", "<id>", serialized)
            serialized = re.sub(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", "<uuid>",
                                serialized)
            # Evidence entries are ordered by their per-asset identifiers; citation order is asserted below.
            value = json.loads(serialized)
            for part in ("context", "reply"):
                if isinstance(value[part].get("evidence"), list):
                    value[part]["evidence"].sort(key=lambda entry: json.dumps(entry, sort_keys=True))
            return json.dumps(value, sort_keys=True)

        critical = json.dumps(replies["host-critical"]).lower()
        for protected in ("critical-asset", "critical_asset", "importance", "restricted", "decision_rule_id"):
            self.assertNotIn(protected, critical)
        self.assertNotEqual(items["host-critical"]["decision"]["action_band"],
                            items["host-ordinary"]["decision"]["action_band"])
        self.maxDiff = None
        self.assertEqual(normalized("host-critical"), normalized("host-ordinary"))
        for asset_id, item in items.items():
            view = replies[asset_id]["context"]["critical_exposure"]
            self.assertEqual(view["decision"]["action_band"], item["decision"]["action_band"])
            self.assertEqual(replies[asset_id]["reply"]["evidence"][0]["evidence_id"], f"finding:{item['finding_id']}")

    def test_asset_state_received_after_a_cutoff_is_not_presented_as_that_cutoff(self) -> None:
        """A delayed metadata change, observed before the cutoff and received after it, refuses the cutoff."""

        from app.canonical_ingestion import endpoint_envelope, ingest
        from app.endpoint_agent_contracts import EndpointInventoryRequest
        from app.endpoint_agent_identity import authenticate_agent_request
        from app.vulnerability_store import SqlVulnerabilityStore

        observed = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=30)
        self.reviewed_git_site(observed, {"host-win-a": (self.GIT_PUBLISHER, "2.49.0")})
        admin = self.admin()
        _, rita = self.ready_operator(admin, "rita", site="site-a", role="responder")
        before = self.body(rita, "/critical-exposures?site_id=site-a")["items"][0]
        finding_id = before["finding_id"]
        decision_before = self.body(rita, f"/decisions/findings/{finding_id}")
        match_before = SqlVulnerabilityStore().list_matches(site_id="site-a", limit=10)["items"][0]
        cutoff = datetime.now(timezone.utc)
        query = "as_of=" + cutoff.isoformat().replace("+", "%2B")
        paths = (f"/critical-exposures?site_id=site-a&{query}", f"/critical-exposures/{finding_id}?{query}",
                 f"/critical-exposures/{finding_id}/evaluation-packet?blinded=true&{query}")
        for path in paths:
            self.assertEqual(rita.call("GET", path).status, 200, path)
        genuine = self.body(rita, paths[1])
        self.assertEqual(genuine["temporal"]["conflicts"], [])
        time.sleep(0.05)

        # The same authenticated agent delivers a metadata change late: observed before the cutoff,
        # received after it. Only the receipt is persisted; the decision and match are not re-evaluated.
        late = (observed + timedelta(minutes=1)).isoformat()
        context = authenticate_agent_request(provided_token=self.issue_agent_credential("site-a", platform="windows"))
        payload = EndpointInventoryRequest.model_validate({
            "schema_version": "oaw.endpoint-inventory.v1", "inventory_batch_id": "win-site-a-delayed",
            "observed_at": late, "inventory_mode": "complete", "agent_version": "0.1.0",
            "platform": "windows", "architecture": "amd64",
            "software_sources": [{"source_id": "windows-uninstall-64", "platform": "windows", "status": "complete",
                                  "observed_at": late, "record_count": 1, "truncated": False,
                                  "limitations": ["machine-scope-only"]}],
            "assets": [{"asset_id": "host-win-a", "hostname": "host-win-a.example.test",
                        "os": "Fictional Windows 2", "platform": "windows", "architecture": "amd64",
                        "management_capabilities": ["delayed-capability-report"],
                        "components": [{"component_type": "application", "ecosystem": "generic", "name": "Git",
                                        "version": "2.49.0", "vendor": self.GIT_PUBLISHER,
                                        "package_manager": "windows-registry", "install_scope": "system",
                                        "collection_source_id": "windows-uninstall-64",
                                        "source_record_id": "Git_is1",
                                        "evidence_method": "windows-uninstall-registry",
                                        "observed_at": late, "confidence": 0.9}]}]})
        ingest(endpoint_envelope(payload=payload, context=context, received_at=datetime.now(timezone.utc)))
        stored = self.rows("SELECT metadata_json, observed_at, updated_at FROM control_tower_assets "
                           "WHERE site_id = 'site-a' AND asset_id = 'host-win-a'")[0]
        self.assertEqual(stored["metadata_json"].get("management_capabilities"), ["delayed-capability-report"])
        self.assertLessEqual(stored["observed_at"], cutoff)
        self.assertGreater(stored["updated_at"], cutoff)
        self.assertEqual(self.body(rita, f"/decisions/findings/{finding_id}")["evaluated_at"],
                         decision_before["evaluated_at"])
        match_after = SqlVulnerabilityStore().list_matches(site_id="site-a", limit=10)["items"][0]
        self.assertEqual((match_after["match_id"], match_after["evaluated_at"], match_after["match_status"]),
                         (match_before["match_id"], match_before["evaluated_at"], match_before["match_status"]))

        # The earlier cutoff is refused, never mixed; the current view carries the new receipt.
        for path in paths:
            reply = rita.call("GET", path)
            self.assertEqual(reply.status, 409, (path, reply.body))
        current = self.body(rita, f"/critical-exposures/{finding_id}")
        self.assertGreater(datetime.fromisoformat(current["temporal"]["inputs"]["controls"]["received_at"]), cutoff)

    def test_critical_exposure_flows_from_reviewed_identity_to_advisor_and_export(self) -> None:
        """Observed Windows Git -> reviewed product -> applicability -> decision -> Advisor -> sanitized packet."""

        import tempfile

        from app.advisory_store import SqlAdvisoryStore
        from app.exposure_evidence_store import SqlExposureEvidenceStore
        from app.vulnerability_service import evaluate_vulnerabilities
        from app.vulnerability_store import SqlVulnerabilityStore

        directory = tempfile.mkdtemp(prefix="oaw-product-mappings-")
        self.addCleanup(lambda: [os.remove(os.path.join(directory, name)) for name in os.listdir(directory)]
                        and os.rmdir(directory))
        environment = patch.dict(os.environ, {
            "OPENASSETWATCH_PRODUCT_MAPPINGS_PATH": self.write_product_mappings(directory)})
        environment.start()
        self.addCleanup(environment.stop)

        now = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=5)
        catalog, checksum = self.synthetic_git_catalog()
        SqlAdvisoryStore().import_catalog(catalog=catalog, checksum=checksum, imported_at=now)
        self.ingest_windows_software("site-a", now, {
            "host-win-a": (self.GIT_PUBLISHER, "2.49.0"),                       # controlled positive
            "host-win-confusable": ("The Git Development Community Ltd", "2.49.0"),  # confusable publisher
        })
        self.ingest_windows_software("site-b", now, {"host-win-b": (self.GIT_PUBLISHER, "2.49.1")})  # fixed

        matches = {item["asset_id"]: item for site in ("site-a", "site-b")
                   for item in SqlVulnerabilityStore().list_matches(site_id=site, limit=200)["items"]}
        self.assertEqual(matches["host-win-a"]["match_status"], "affected")
        self.assertEqual(matches["host-win-a"]["matched_identifier"],
                         "reviewed-product:git-scm/git@pmap-git-for-windows@r1")
        self.assertEqual(matches["host-win-b"]["match_status"], "fixed")
        self.assertNotIn("host-win-confusable", matches)

        SqlExposureEvidenceStore().record(
            "site-a", asset_id="host-win-a", protocol="tcp", port=443, boundary="internet", assertion="reachable",
            evidence_kind="configuration-review", evidence_reference="controlled-fixture-firewall-review",
            observed_at=now - timedelta(hours=1), valid_until=now + timedelta(days=30),
            reason="Controlled fixture", actor="api-admin-token", supersedes_evidence_id=None,
            expected_revision=None)

        admin = self.admin()
        _, alice = self.ready_operator(admin, "alice", site="site-a")
        rita_summary, rita = self.ready_operator(admin, "rita", site="site-a", role="responder")
        _, bob = self.ready_operator(admin, "bob", site="site-b", role="responder")
        _, carol = self.ready_operator(admin, "carol")

        listing = self.body(alice, "/critical-exposures?site_id=site-a")
        self.assertEqual(listing["total"], 1, listing)
        item = listing["items"][0]
        finding_id = item["finding_id"]
        self.assertEqual(item["priority_rank"], 1)
        self.assertEqual(item["decision"]["finding_rule_id"], "vulnerable-component")
        self.assertEqual(item["software"]["product_identity"],
                         {"state": "reviewed", "vendor": "git-scm", "product": "git",
                          "mapping_ref": "pmap-git-for-windows@r1"})
        self.assertEqual(item["software"]["installed_version"], "2.49.0")
        self.assertTrue(item["software"]["observation_evidence_ids"])
        self.assertTrue(all(value.startswith("cpv_") for value in item["software"]["observation_evidence_ids"]))
        self.assertEqual(item["applicability"]["match_id"], matches["host-win-a"]["match_id"])
        self.assertEqual(item["applicability"]["advisory"]["source_record_id"], "OAW-SYNTHETIC-2099-0001")
        self.assertEqual(item["exposure"]["asset_exposure"], "internet-reachable")
        self.assertEqual(item["exposure"]["component_reachability"], "unknown")
        self.assertEqual(item["exploitation"]["public_exploit"]["state"], "unknown")
        self.assertEqual(item["controls"]["effectiveness"], "not-validated")
        for code in ("COMPONENT_REACHABILITY_UNKNOWN", "CONTROL_EFFECTIVENESS_NOT_VALIDATED",
                     "PUBLIC_EXPLOIT_AVAILABILITY_UNKNOWN", "EXPLOITATION_PROBABILITY_NOT_SOURCED"):
            self.assertIn(code, item["unknowns"])
        # No KEV catalog is active in this run: exploitation is unavailable, never a negative.
        self.assertEqual(item["exploitation"]["active"]["state"], "unavailable")
        self.assertIn("ACTIVE_EXPLOITATION_UNKNOWN", item["unknowns"])
        self.assertTrue(listing["ordering_complete"])
        self.assertEqual((listing["offset"], listing["truncated"]), (0, False))
        self.assertEqual(item["temporal"]["conflicts"], [])
        self.assertEqual(item["temporal"]["unverifiable"], [])
        self.assertEqual(item["temporal"]["historical_reconstruction"], "exposure-evidence-only")
        self.assertTrue(item["exposure"]["services_complete"])
        # The declared advisory criteria of the entry selected by identity and platform.
        declared = {"state": "declared", "exact_versions": [], "fixed_versions": ["2.49.1"],
                    "ranges": [{"introduced": "2.0.0", "introduced_unbounded": False, "introduced_inclusive": True,
                                "fixed": "2.49.1", "fixed_inclusive": False, "last_affected_inclusive": True}],
                    "complete": True}
        self.assertEqual(item["applicability"]["declared_criteria"], declared)
        # The protected decision read and the critical exposure view agree.
        decision = self.body(alice, f"/decisions/findings/{finding_id}")
        self.assertEqual((item["decision"]["action_band"], item["decision"]["urgency"],
                          item["decision"]["reason_codes"], item["decision"]["input_digest"]),
                         (decision["action_band"], decision["urgency"], decision["reason_codes"],
                          decision["input_digest"]))
        self.assertEqual(self.body(alice, f"/critical-exposures/{finding_id}?as_of={item['as_of']}"
                                   .replace("+", "%2B"))["finding_id"], finding_id)
        self.assertEqual(self.body(bob, "/critical-exposures?site_id=site-b")["total"], 0)

        # Fail closed: anonymous, ungranted, foreign and missing are refused alike.
        self.assertEqual(self.browser().call("GET", "/critical-exposures?site_id=site-a").status, 401)
        missing = "fnd_" + "0" * 32
        for principal in (bob, carol):
            self.assertParity(principal, f"/critical-exposures/{finding_id}", f"/critical-exposures/{missing}")
            self.assertParity(principal, f"/critical-exposures/{finding_id}/evaluation-packet?blinded=true",
                              f"/critical-exposures/{missing}/evaluation-packet?blinded=true")
        self.assertParity(bob, "/critical-exposures?site_id=site-a", "/critical-exposures?site_id=nowhere")
        # A viewer without advisor.query cannot export; the site is hidden exactly like a missing finding.
        self.assertParity(alice, f"/critical-exposures/{finding_id}/evaluation-packet?blinded=true",
                          f"/critical-exposures/{missing}/evaluation-packet?blinded=true")
        # A cutoff before the decision cannot be reconstructed: refused, never mixed. Authorization comes first.
        old = "as_of=2000-01-01T00:00:00%2B00:00"
        self.assertEqual(alice.call("GET", f"/critical-exposures?site_id=site-a&{old}").status, 409)
        self.assertEqual(alice.call("GET", f"/critical-exposures/{finding_id}?{old}").status, 409)
        self.assertEqual(rita.call("GET", f"/critical-exposures/{finding_id}/evaluation-packet?blinded=true&{old}")
                         .status, 409)
        self.assertParity(bob, f"/critical-exposures/{finding_id}?{old}", f"/critical-exposures/{missing}?{old}")
        # A future cutoff is refused, also for a site with nothing to project.
        future = "as_of=" + (datetime.now(timezone.utc) + timedelta(days=1)).isoformat().replace("+", "%2B")
        self.assertEqual(alice.call("GET", f"/critical-exposures?site_id=site-a&{future}").status, 400)
        self.assertEqual(alice.call("GET", f"/critical-exposures/{finding_id}?{future}").status, 400)
        self.assertEqual(bob.call("GET", f"/critical-exposures?site_id=site-b&{future}").status, 400)

        # The sanitized packet: identical for the identical snapshot, allowlisted, optionally blinded.
        as_of = item["as_of"].replace("+", "%2B")
        packet_path = f"/critical-exposures/{finding_id}/evaluation-packet?as_of={as_of}"
        first = self.body(rita, packet_path + "&blinded=false")
        second = self.body(rita, packet_path + "&blinded=false")
        self.assertEqual(first, second)
        blinded = self.body(rita, packet_path + "&blinded=true")
        self.assertNotIn("decision", blinded)
        self.assertEqual(first["decision"]["action_band"], item["decision"]["action_band"])
        serialized = json.dumps([first, blinded])
        for sensitive in ("site-a", "host-win-a", "example.test", self.GIT_PUBLISHER, finding_id,
                          item["applicability"]["match_id"], "cpv_", "exv_", "pmap-git-for-windows",
                          item["software"]["component_id"]):
            self.assertNotIn(sensitive, serialized)
        self.assertEqual(first["software"]["canonical_product"], "git-scm/git")
        self.assertEqual(first["applicability"]["advisory_record"], "OAW-SYNTHETIC-2099-0001")
        self.assertEqual(first["applicability"]["status"], "affected")
        self.assertNotIn("status", blinded["applicability"])
        self.assertEqual(blinded["software"]["installed_version"], "2.49.0")
        criteria = {"state": "declared", "exact_versions": [], "fixed_versions": ["2.49.1"],
                    "ranges": [">=2.0.0, <2.49.1"], "complete": True}
        for packet in (first, blinded):
            self.assertEqual(packet["applicability"]["version_criteria"], criteria)
            self.assertNotIn("affected_range", packet["applicability"])
            self.assertNotIn("fixed_version", packet["applicability"])
        # The digest covers exactly the delivered JSON.
        for packet in (first, blinded):
            content = {key: value for key, value in packet.items() if key != "content_digest"}
            self.assertEqual(packet["content_digest"], hashlib.sha256(
                json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
            ).hexdigest())

        # The Advisor explains the same server-issued decision and cites the finding first.
        before = self.deterministic_state()
        reply = self.ask(rita, {"question": "Why does host-win-b matter more?", "site_id": "site-a",
                                "finding_id": finding_id})
        self.assertEqual(reply.status, 200, reply.body)
        cited = [entry["evidence_id"] for entry in reply.body["evidence"]]
        self.assertEqual(cited[:2], [f"finding:{finding_id}", item["applicability"]["match_id"]])
        self.assertIn("git-scm/git", reply.body["answer"])
        self.assertIn("COMPONENT_REACHABILITY_UNKNOWN", reply.body["answer"])
        self.assertIn(item["decision"]["action_band"], reply.body["answer"])
        self.assertNotIn("importance", reply.body["answer"].lower())
        self.assertNotIn("priority 1", reply.body["answer"].lower())
        self.assertEqual(self.deterministic_state(), before)

        # A withdrawn mapping removes the identity, never the vulnerability.
        self.write_product_mappings(directory, status="withdrawn", revision=2)
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        match = {entry["asset_id"]: entry
                 for entry in SqlVulnerabilityStore().list_matches(site_id="site-a", limit=200)["items"]}["host-win-a"]
        self.assertEqual(match["match_status"], "identity-uncertain")
        self.assertIn("reviewed-product-mapping-not-current", match["reason_codes"])
        self.assertIsNone(match.get("resolved_at"))
        after = self.body(alice, "/critical-exposures?site_id=site-a")["items"]
        # Uncertainty is not a resolution basis: the earlier finding stays open beside the new one.
        self.assertEqual(sorted(entry["decision"]["finding_rule_id"] for entry in after),
                         ["advisory-identity-uncertain", "vulnerable-component"])
        for entry in after:
            self.assertEqual(entry["applicability"]["match_status"], "identity-uncertain")
            self.assertEqual(entry["software"]["product_identity"]["state"], "candidate")
            self.assertIn("PRODUCT_IDENTITY_NOT_REVIEWED", entry["unknowns"])
        # The uncertain outcome changes no declared criteria in the blinded packet.
        uncertain = self.body(rita, f"/critical-exposures/{finding_id}/evaluation-packet?blinded=true")
        self.assertEqual(uncertain["applicability"]["version_criteria"], criteria)
        self.assertNotIn("status", uncertain["applicability"])
        self.assertNotIn("decision", uncertain)

        # A missing mapping (catalog without it) keeps the uncertainty, the history and the open findings.
        with open(os.path.join(directory, "product-mappings.json"), "w", encoding="utf-8") as handle:
            json.dump({"schema_version": "oaw.product-mappings.v1", "catalog_version": "controlled-r3",
                       "mappings": []}, handle)
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        missing_mapping = {entry["asset_id"]: entry for entry in
                           SqlVulnerabilityStore().list_matches(site_id="site-a", limit=200)["items"]}["host-win-a"]
        self.assertEqual(missing_mapping["match_status"], "identity-uncertain")
        self.assertIsNone(missing_mapping.get("resolved_at"))
        history = SqlVulnerabilityStore().list_history(match_id=missing_mapping["match_id"], limit=50)
        self.assertIn("affected", {entry.get("current_status") for entry in history})
        self.assertEqual(sorted(entry["decision"]["finding_rule_id"]
                                for entry in self.body(alice, "/critical-exposures?site_id=site-a")["items"]),
                         ["advisory-identity-uncertain", "vulnerable-component"])

        # Revocation ends access to the export within the same session.
        self.revoke(admin, rita_summary["operator_id"], "site-a")
        self.assertParity(rita, packet_path + "&blinded=true",
                          f"/critical-exposures/{missing}/evaluation-packet?blinded=true")

    # ------------------------------------------------- advisory evidence integrity

    FIXTURE_PACKAGE = "oaw-fixture-lib"

    def ingest_linux_packages(self, site: str, observed: datetime, packages: dict[str, str], batch: str) -> None:
        """A complete dpkg inventory of host-linux-a through the authenticated production write path."""

        from app import main
        from app.canonical_ingestion import endpoint_envelope, ingest
        from app.endpoint_agent_contracts import EndpointInventoryRequest
        from app.endpoint_agent_identity import authenticate_agent_request

        context = authenticate_agent_request(provided_token=self.issue_agent_credential(site, platform="linux"))
        payload = EndpointInventoryRequest.model_validate({
            "schema_version": "oaw.endpoint-inventory.v1", "inventory_batch_id": batch,
            "observed_at": observed.isoformat(), "inventory_mode": "complete", "agent_version": "0.1.0",
            "platform": "linux", "architecture": "amd64",
            "software_sources": [{"source_id": "linux-dpkg", "platform": "linux", "status": "complete",
                                  "observed_at": observed.isoformat(), "record_count": len(packages),
                                  "truncated": False}],
            "assets": [{"asset_id": "host-linux-a", "hostname": "host-linux-a.example.test",
                        "os": "Fictional Linux 1", "platform": "linux", "architecture": "amd64",
                        "components": [{"component_type": "operating-system-package", "ecosystem": "deb",
                                        "name": name, "version": version, "architecture": "amd64",
                                        "package_manager": "dpkg", "install_scope": "system",
                                        "collection_source_id": "linux-dpkg", "source_record_id": f"{name}:amd64",
                                        "evidence_method": "dpkg-native-query", "observed_at": observed.isoformat(),
                                        "confidence": 0.95} for name, version in sorted(packages.items())]}]})
        acknowledgement = ingest(endpoint_envelope(payload=payload, context=context, received_at=observed))
        main._run_canonical_inventory_evaluation(canonical_collection_id=acknowledgement.canonical_collection_id)

    @staticmethod
    def package_catalog(affected: list[dict[str, Any]]):
        """One controlled synthetic package advisory. It is not a real vulnerability."""

        from app.advisory_catalog import parse_catalog_bytes

        return parse_catalog_bytes(json.dumps({
            "schema_version": "oaw.advisory-catalog.v1", "catalog_version": "controlled-package-2026.1",
            "source": {"name": "OpenAssetWatch Controlled Fixture", "version": "2026.1", "license": "Apache-2.0",
                       "provenance": "Controlled synthetic record for critical exposure tests; not a real advisory."},
            "generated_at": "2026-12-01T00:00:00Z",
            "advisories": [{
                "id": "OAW-SYNTHETIC-2099-0002", "aliases": [],
                "title": "Controlled synthetic package advisory (not a real vulnerability)",
                "summary": "Fictional entries used only to exercise identity-independent evidence export.",
                "severity": "high", "cvss": 8.1, "known_exploited": False,
                "published_at": "2026-11-01T00:00:00Z", "modified_at": "2026-12-01T00:00:00Z",
                "affected": affected,
                "references": [{"type": "advisory",
                                "url": "https://advisories.example.invalid/OAW-SYNTHETIC-2099-0002"}],
            }],
        }).encode("utf-8"))

    @staticmethod
    def flattened(value: Any, prefix: str = "") -> dict[str, Any]:
        if isinstance(value, dict):
            return {path: item for key, child in value.items()
                    for path, item in OperatorAccessPostgresTests.flattened(child, f"{prefix}.{key}").items()}
        return {prefix: value}

    def test_package_and_name_only_entries_export_one_evidence_set_for_every_outcome(self) -> None:
        """One advisory with a package-specific exact version and a name-only range for the same product.
        The real matcher's winner switches from affected/package to uncertain/name-only with the installed
        version; the blinded identity, criteria, codes and field presence do not."""

        from app.advisory_store import SqlAdvisoryStore
        from app.vulnerability_service import evaluate_vulnerabilities
        from app.vulnerability_store import SqlVulnerabilityStore

        first = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=10)
        self.ingest_linux_packages("site-a", first, {self.FIXTURE_PACKAGE: "1.4.2"}, "lin-site-a-1")
        identifier = self.rows("SELECT canonical_identifier FROM asset_components WHERE site_id = 'site-a' "
                               "AND normalized_name = :name", name=self.FIXTURE_PACKAGE)[0]["canonical_identifier"]
        self.assertTrue(identifier.startswith("pkg:deb/"), identifier)
        catalog, checksum = self.package_catalog([
            {"ecosystem": "deb", "name": self.FIXTURE_PACKAGE, "identifier": identifier,
             "exact_versions": ["1.4.2"]},
            {"ecosystem": "deb", "name": self.FIXTURE_PACKAGE,
             "ranges": [{"introduced": "1.0.0", "introduced_inclusive": True, "fixed": "3.0.0",
                         "fixed_inclusive": False}], "fixed_versions": ["3.0.0"]},
        ])
        SqlAdvisoryStore().import_catalog(catalog=catalog, checksum=checksum, imported_at=first)
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        admin = self.admin()
        _, rita = self.ready_operator(admin, "rita", site="site-a", role="responder")

        def read(finding_id: str | None = None) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
            match = SqlVulnerabilityStore().list_matches(site_id="site-a", limit=10)["items"][0]
            items = self.body(rita, "/critical-exposures?site_id=site-a")["items"]
            item = next(entry for entry in items if entry["finding_id"] == finding_id) if finding_id else next(
                entry for entry in items if entry["decision"]["finding_rule_id"] == "vulnerable-component")
            return match, item, self.body(rita, f"/critical-exposures/{item['finding_id']}/evaluation-packet"
                                                "?blinded=true")

        affected_match, affected_item, affected_packet = read()
        self.assertEqual((affected_match["match_status"], affected_match["matched_identifier"]),
                         ("affected", identifier))
        self.ingest_linux_packages("site-a", first + timedelta(minutes=5), {self.FIXTURE_PACKAGE: "1.4.3"},
                                   "lin-site-a-2")
        uncertain_match, uncertain_item, uncertain_packet = read(affected_item["finding_id"])
        self.assertEqual(uncertain_match["match_id"], affected_match["match_id"])
        self.assertEqual(uncertain_match["match_status"], "identity-uncertain")
        self.assertNotEqual(uncertain_match["affected_id"], affected_match["affected_id"])
        self.assertNotEqual(uncertain_match["matched_identifier"], identifier)

        # Only facts allowed to change differ: the installed version and its observation evidence (the
        # component's own records, the same for every entry), the read time and the digest.
        before, after = self.flattened(affected_packet), self.flattened(uncertain_packet)
        changed = {path for path in set(before) | set(after) if before.get(path) != after.get(path)}
        self.assertEqual(changed, {".as_of", ".software.installed_version", ".software.observation_evidence",
                                   ".content_digest"},
                         {path: (before.get(path), after.get(path)) for path in changed})
        self.assertEqual(set(before), set(after))
        self.assertEqual(affected_packet["unknowns"], uncertain_packet["unknowns"])
        self.assertEqual(affected_packet["withheld"], uncertain_packet["withheld"])
        # The identity basis is the observed package identifier, whatever entry won.
        for packet in (affected_packet, uncertain_packet):
            self.assertEqual(packet["software"]["identity_state"], "package-identifier")
            self.assertIsNone(packet["software"]["canonical_product"])
            self.assertEqual(packet["applicability"]["version_criteria"],
                             {"state": "declared", "exact_versions": ["1.4.2"], "fixed_versions": [], "ranges": [],
                              "complete": True})
            self.assertIn("ADVISORY_ENTRY_IDENTITY_UNCERTAIN", packet["unknowns"], packet["withheld"])
            self.assertNotIn("3.0.0", json.dumps(packet))
            self.assertNotIn("status", packet["applicability"])
            self.assertNotIn("decision", packet)
        self.assertEqual((before[".software.installed_version"], after[".software.installed_version"]),
                         ("1.4.2", "1.4.3"))
        for packet in (affected_packet, uncertain_packet):
            content = {key: value for key, value in packet.items() if key != "content_digest"}
            self.assertEqual(packet["content_digest"], hashlib.sha256(json.dumps(
                content, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")).hexdigest())
        # The detail view carries the same outcome-independent identity basis.
        self.assertEqual(affected_item["software"]["observed_identity"], uncertain_item["software"]["observed_identity"])
        self.assertEqual(affected_item["applicability"]["declared_criteria"],
                         uncertain_item["applicability"]["declared_criteria"])
        # The unblinded packet still states each verdict.
        statuses = [self.body(rita, f"/critical-exposures/{affected_item['finding_id']}/evaluation-packet"
                                    "?blinded=false")["applicability"]["status"]]
        self.assertEqual(statuses, ["identity-uncertain"])

        # The finding the uncertain outcome itself produced (an informational rule with its own freshness
        # clock) exports the same blinded evidence as the affected outcome's finding did.
        items = self.body(rita, "/critical-exposures?site_id=site-a")["items"]
        own = next(entry for entry in items if entry["decision"]["finding_rule_id"] == "advisory-identity-uncertain")
        own_packet = self.body(rita, f"/critical-exposures/{own['finding_id']}/evaluation-packet?blinded=true")
        own_flat = self.flattened(own_packet)
        changed = {path for path in set(before) | set(own_flat) if before.get(path) != own_flat.get(path)}
        self.assertEqual(changed, {".as_of", ".software.installed_version", ".software.observation_evidence",
                                   ".content_digest"},
                         {path: (before.get(path), own_flat.get(path)) for path in changed})
        self.assertEqual(own_packet["unknowns"], affected_packet["unknowns"])
        self.assertEqual(own_packet["severity"], affected_packet["severity"])

    def import_git_revision(self, imported_at: datetime, **values: Any) -> str:
        """Replace the controlled git advisory under the same source ID; returns the new record checksum."""

        from app.advisory_store import SqlAdvisoryStore

        catalog, checksum = self.synthetic_git_catalog(**values)
        SqlAdvisoryStore().import_catalog(catalog=catalog, checksum=checksum, imported_at=imported_at)
        return self.rows("SELECT checksum FROM advisories WHERE source_record_id = 'OAW-SYNTHETIC-2099-0001'"
                         )[0]["checksum"]

    REVISION_2 = {
        "affected": [{"ecosystem": "generic", "name": "git", "vendor": "git-scm", "platforms": ["windows"],
                      "ranges": [{"introduced": "2.0.0", "introduced_inclusive": True, "fixed": "2.50.3",
                                  "fixed_inclusive": False}], "fixed_versions": ["2.50.3"]}],
        "catalog_version": "controlled-git-2026.2", "modified_at": "2026-12-07T13:31:17Z", "cvss": 7.7,
    }

    def test_replaced_advisory_revision_is_never_cited_for_a_match_evaluated_before_it(self) -> None:
        """Old match, replacement under the same source ID, failed, delayed and retried reevaluation."""

        from pathlib import Path

        from app.kev_catalog import canonical_kev_bytes, normalize_cisa_kev_catalog, parse_cisa_kev_bytes
        from app.kev_store import import_kev_catalog
        from app.vulnerability_service import evaluate_vulnerabilities
        from app.vulnerability_store import SqlVulnerabilityStore

        now = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=10)
        directory = self.reviewed_git_site(now, {"host-win-a": (self.GIT_PUBLISHER, "2.49.0")})
        store = SqlVulnerabilityStore()
        match = store.list_matches(site_id="site-a", limit=10)["items"][0]
        old_checksum = match["advisory_checksum"]
        admin = self.admin()
        _, rita = self.ready_operator(admin, "rita", site="site-a", role="responder")
        item = self.body(rita, "/critical-exposures?site_id=site-a")["items"][0]
        finding_id = item["finding_id"]
        self.assertEqual(item["applicability"]["advisory"]["checksum"], old_checksum)
        self.assertEqual(item["applicability"]["declared_criteria"]["fixed_versions"], ["2.49.1"])
        cutoff = datetime.now(timezone.utc)
        query = "as_of=" + cutoff.isoformat().replace("+", "%2B")
        cutoff_paths = (f"/critical-exposures?site_id=site-a&{query}", f"/critical-exposures/{finding_id}?{query}",
                        f"/critical-exposures/{finding_id}/evaluation-packet?blinded=true&{query}")
        for path in cutoff_paths:
            self.assertEqual(rita.call("GET", path).status, 200, path)
        time.sleep(0.05)

        # An active KEV catalog lists a CVE that only the replacement revision declares.
        fixture = Path(__file__).resolve().parent / "fixtures" / "cisa-kev" / "catalog-v1.json"
        kev = normalize_cisa_kev_catalog(parse_cisa_kev_bytes(fixture.read_bytes()))
        cve = kev.records[0].cve_id
        with self.database_engine.begin() as connection:
            import_kev_catalog(connection, catalog=kev, checksum=hashlib.sha256(canonical_kev_bytes(kev)).hexdigest(),
                               imported_at=now, catalog_sequence=1, source_digest="c" * 64,
                               provenance={"source": kev.source.model_dump(mode="json")})
        new_checksum = self.import_git_revision(datetime.now(timezone.utc), aliases=[cve], **self.REVISION_2)
        self.assertNotEqual(new_checksum, old_checksum)
        history = store.list_history(match_id=match["match_id"], limit=50)

        def assert_pending(label: str) -> None:
            listing = self.body(rita, "/critical-exposures?site_id=site-a")
            detail = self.body(rita, f"/critical-exposures/{finding_id}")
            packets = [self.body(rita, f"/critical-exposures/{finding_id}/evaluation-packet?blinded={flag}")
                       for flag in ("true", "false")]
            reply = self.ask(rita, {"question": "Why does this finding matter?", "site_id": "site-a",
                                    "finding_id": finding_id})
            self.assertEqual(reply.status, 200, reply.body)
            serialized = json.dumps([listing, detail, packets, reply.body])
            for current in (new_checksum, "2.50.3", "controlled-git-2026.2", cve, "13:31:17"):
                self.assertNotIn(current, serialized, (label, current))
            for path in cutoff_paths:
                self.assertEqual(rita.call("GET", path).status, 409, (label, path))
            for entry in (listing["items"][0], detail):
                advisory = entry["applicability"]["advisory"]
                self.assertEqual((advisory["checksum"], advisory.get("evidence_state")),
                                 (old_checksum, "pending-reevaluation"), label)
                self.assertIsNone(advisory["revision"], label)
                self.assertEqual(entry["applicability"]["declared_criteria"]["state"], "pending", label)
                self.assertEqual(entry["exploitation"]["active"]["state"], "unknown", label)
                self.assertIsNone(entry["severity"]["cvss"], label)
                self.assertIn("ADVISORY_REVISION_REEVALUATION_PENDING", entry["unknowns"], label)
                self.assertEqual(entry["remediation"]["basis"], "advisory-revision-pending", label)
                self.assertNotIn("2.49.1", entry["remediation"]["action"], label)
                self.assertIn("advisory_revision", entry["temporal"]["unverifiable"], label)
            for packet in packets:
                self.assertEqual(packet["applicability"]["advisory_checksum"], old_checksum, label)
                self.assertEqual(packet["applicability"]["advisory_evidence_state"], "pending-reevaluation", label)
                self.assertEqual(packet["applicability"]["version_criteria"]["state"], "pending", label)
                self.assertIn("ADVISORY_REVISION_REEVALUATION_PENDING", packet["unknowns"], label)
            self.assertIn("ADVISORY_REVISION_REEVALUATION_PENDING", reply.body["answer"], label)
            # No false remediation: the finding and the match outcome stay open.
            self.assertEqual(self.body(rita, f"/findings/{finding_id}")["status"], "active", label)
            stored = store.list_matches(site_id="site-a", limit=10)["items"][0]
            self.assertEqual((stored["match_status"], stored.get("resolved_at")), ("affected", None), label)

        assert_pending("replacement before reevaluation")

        # A failed reevaluation (unreadable reviewed mappings) changes no match and no history.
        mapping_path = os.path.join(directory, "product-mappings.json")
        with open(mapping_path, "w", encoding="utf-8") as handle:
            handle.write("{not json")
        with self.assertRaises(Exception):
            evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        self.assertEqual(self.rows("SELECT status FROM vulnerability_evaluation_runs ORDER BY started_at DESC "
                                   "LIMIT 1")[0]["status"], "failed")
        self.write_product_mappings(directory)
        self.assertEqual(store.list_history(match_id=match["match_id"], limit=50), history)
        assert_pending("after a failed reevaluation")

        # A delayed run that read the advisory before the current match evaluation never applies.
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a",
                                 now=match["evaluated_at"] - timedelta(minutes=1))
        self.assertEqual(store.list_history(match_id=match["match_id"], limit=50), history)
        assert_pending("after a delayed run")

        # The retried reevaluation evaluates the replacement; history keeps both revisions.
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        reevaluated = store.list_matches(site_id="site-a", limit=10)["items"][0]
        self.assertEqual((reevaluated["match_status"], reevaluated["installed_version"]), ("affected", "2.49.0"))
        latest = store.list_history(match_id=match["match_id"], limit=50)
        self.assertEqual(len(latest), len(history) + 1)
        self.assertEqual((latest[0]["previous_advisory_checksum"], latest[0]["current_advisory_checksum"]),
                         (old_checksum, new_checksum))
        self.assertIn(old_checksum, {entry["current_advisory_checksum"] for entry in latest[1:]})
        detail = self.body(rita, f"/critical-exposures/{finding_id}")
        advisory = detail["applicability"]["advisory"]
        self.assertEqual((advisory["checksum"], advisory.get("evidence_state")), (new_checksum, "verified"))
        self.assertEqual(detail["applicability"]["declared_criteria"]["fixed_versions"], ["2.50.3"])
        self.assertEqual(detail["exploitation"]["active"]["state"], "reported-in-kev")
        self.assertEqual(detail["severity"]["cvss"], 7.7)
        self.assertIn("2.50.3", detail["remediation"]["action"])
        self.assertNotIn("ADVISORY_REVISION_REEVALUATION_PENDING", detail["unknowns"])
        self.assertEqual(detail["temporal"]["unverifiable"], [])
        self.assertEqual(self.body(rita, f"/findings/{finding_id}")["status"], "active")
        self.assertIsNone(reevaluated.get("resolved_at"))
        packet = self.body(rita, f"/critical-exposures/{finding_id}/evaluation-packet?blinded=true")
        self.assertEqual(packet["applicability"]["advisory_checksum"], new_checksum)
        self.assertEqual(packet["applicability"]["version_criteria"]["fixed_versions"], ["2.50.3"])
        # The earlier cutoff stays refused: the match it would need was replaced after it.
        for path in cutoff_paths:
            self.assertEqual(rita.call("GET", path).status, 409, path)

    def test_rotation_between_the_match_and_advisory_reads_is_reported_not_combined(self) -> None:
        """A replacement that lands between the reader's match read and its advisory read."""

        from app.advisory_store import SqlAdvisoryStore

        now = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=10)
        self.reviewed_git_site(now, {"host-win-a": (self.GIT_PUBLISHER, "2.49.0")})
        admin = self.admin()
        _, rita = self.ready_operator(admin, "rita", site="site-a", role="responder")
        item = self.body(rita, "/critical-exposures?site_id=site-a")["items"][0]
        old_checksum = item["applicability"]["advisory"]["checksum"]
        original = SqlAdvisoryStore.list_advisories_for_matching
        rotated: list[str] = []

        def rotating(store: Any, **kwargs: Any) -> list[dict[str, Any]]:
            if not rotated:
                rotated.append(self.import_git_revision(datetime.now(timezone.utc), **self.REVISION_2))
            return original(store, **kwargs)

        with patch.object(SqlAdvisoryStore, "list_advisories_for_matching", rotating):
            detail = self.body(rita, f"/critical-exposures/{item['finding_id']}")
        self.assertEqual(len(rotated), 1)
        # Never the old checksum beside the replacement's criteria, or the reverse.
        serialized = json.dumps(detail)
        for current in (rotated[0], "2.50.3", "13:31:17"):
            self.assertNotIn(current, serialized)
        advisory = detail["applicability"]["advisory"]
        self.assertEqual((advisory["checksum"], advisory.get("evidence_state")),
                         (old_checksum, "pending-reevaluation"))
        self.assertEqual(detail["applicability"]["declared_criteria"]["state"], "pending")

    def test_stale_path_records_the_revision_it_evaluated(self) -> None:
        """A pair no longer produced keeps its status, but a new revision is still recorded as evaluated."""

        from app.vulnerability_service import evaluate_vulnerabilities
        from app.vulnerability_store import SqlVulnerabilityStore

        now = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=10)
        directory = self.reviewed_git_site(now, {"host-win-a": (self.GIT_PUBLISHER, "2.49.0")})
        with open(os.path.join(directory, "product-mappings.json"), "w", encoding="utf-8") as handle:
            json.dump({"schema_version": "oaw.product-mappings.v1", "catalog_version": "controlled-r3",
                       "mappings": []}, handle)
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        store = SqlVulnerabilityStore()
        match = store.list_matches(site_id="site-a", limit=10)["items"][0]
        self.assertEqual(match["match_status"], "identity-uncertain")
        new_checksum = self.import_git_revision(datetime.now(timezone.utc), **self.REVISION_2)
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        after = store.list_matches(site_id="site-a", limit=10)["items"][0]
        self.assertEqual(after["match_status"], "identity-uncertain")
        history = store.list_history(match_id=match["match_id"], limit=50)
        self.assertEqual(history[0]["current_advisory_checksum"], new_checksum)
        admin = self.admin()
        _, rita = self.ready_operator(admin, "rita", site="site-a", role="responder")
        for item in self.body(rita, "/critical-exposures?site_id=site-a")["items"]:
            advisory = item["applicability"]["advisory"]
            self.assertEqual((advisory["checksum"], advisory.get("evidence_state")), (new_checksum, "verified"))
            # The unmapped observation names no advisory entry: the identity stays unresolved.
            self.assertEqual(item["software"]["observed_identity"]["state"], "candidate")
            self.assertEqual(item["applicability"]["declared_criteria"]["state"], "unavailable")

    def test_signed_alias_assessment_snapshot(self) -> None:
        from tests.test_signed_aliases import SignedAliases
        from app.advisory_store import SqlAdvisoryStore
        from app.nvd_applicability import Condition
        from app.nvd_assessment import assess_persisted_match
        from app.vulnerability_store import SqlVulnerabilityStore

        now = datetime.now(timezone.utc).replace(microsecond=0)
        bundle = SignedAliases()
        self.addCleanup(bundle.doCleanups)
        bundle.setUp()
        bundle.mapping["observed"].update(publisher=self.GIT_PUBLISHER, name="Git",
                                          architectures=[], architecture_independent=True,
                                          alias_cpe="a:old:git")
        bundle.mapping["canonical"] = dict(vendor="git-scm", product="git")
        bundle.mapping["mapping_id"] = "pmap-git"
        bundle.write([dict(bundle.entry, value="a:old:git", target="a:git-scm:git")])
        cve = "CVE-2099-10001"
        catalog, checksum = self.synthetic_git_catalog(aliases=[cve])
        with patch.dict(os.environ, bundle.env):
            SqlAdvisoryStore().import_catalog(catalog=catalog, checksum=checksum, imported_at=now-timedelta(minutes=6))
            self.ingest_windows_software("site-a", now-timedelta(minutes=5),
                                         {"host-win-a": (self.GIT_PUBLISHER, "2.49.0")})
            store = SqlVulnerabilityStore()
            row, = store.list_matches(site_id="site-a", limit=10)["items"]
            self.assertEqual(row["component_identity"]["mapping"]["alias_digest"],
                             bundle.env["OPENASSETWATCH_ALIAS_MANIFEST_SHA256"])
            args = dict(authorized_sites=("site-a",), site_id="site-a", asset_id=row["asset_id"],
                        component_id=row["component_id"], match_id=row["match_id"],
                        snapshot_id=row["component_source_snapshot_id"], mapping_ref="pmap-git@r1",
                        cve=cve, revision="sha256:"+"a"*64, valid_from=now-timedelta(hours=1),
                        expires=now+timedelta(hours=1), now=now, prerequisites=True,
                        rule=Condition(("a", "git-scm", "git", "2.49.0", *(["*"]*7))))
            result = assess_persisted_match(store, **args)
            self.assertEqual(result["configuration"], "match", result)
            self.assertEqual(result["vendor_status"], "affected")
            (bundle.root/"aliases.jsonl.gz").write_bytes(b"changed")
            self.assertEqual(assess_persisted_match(store, **args)["configuration"], "unknown")

    def test_repeated_runs_and_mapping_catalog_edits_add_no_history(self) -> None:
        """Only a change of what the matcher used is recorded: not a rerun, nor a catalog version alone."""

        from app.vulnerability_service import evaluate_vulnerabilities
        from app.vulnerability_store import SqlVulnerabilityStore

        now = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=10)
        directory = self.reviewed_git_site(now, {"host-win-a": (self.GIT_PUBLISHER, "2.49.0")})
        path = os.path.join(directory, "product-mappings.json")
        store = SqlVulnerabilityStore()
        match = store.list_matches(site_id="site-a", limit=10)["items"][0]
        self.assertEqual(match["match_status"], "affected")

        def recatalog(version: str) -> None:
            with open(path, encoding="utf-8") as handle:
                catalog = json.load(handle)
            catalog["catalog_version"] = version
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(catalog, handle)

        def assert_unchanged(label: str) -> None:
            before = store.list_history(match_id=match["match_id"], limit=50)
            evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
            self.assertEqual(store.list_history(match_id=match["match_id"], limit=50), before, label)

        # Produced pairs (the matched path).
        assert_unchanged("identical rerun")
        recatalog("controlled-r1-renumbered")
        assert_unchanged("catalog version only")
        # Pairs no longer produced (the stale path).
        recatalog("controlled-r3")
        with open(path, encoding="utf-8") as handle:
            catalog = json.load(handle)
        catalog["mappings"] = []
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(catalog, handle)
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        self.assertEqual(store.list_matches(site_id="site-a", limit=10)["items"][0]["match_status"],
                         "identity-uncertain")
        assert_unchanged("identical stale rerun")
        recatalog("controlled-r4")
        assert_unchanged("stale catalog version only")

    def test_a_new_identity_basis_alone_is_recorded_as_a_new_evaluation(self) -> None:
        """A re-reviewed mapping keeps status, version and revision; its basis is still the evaluated one."""

        from app.vulnerability_service import evaluate_vulnerabilities
        from app.vulnerability_store import SqlVulnerabilityStore

        now = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=10)
        directory = self.reviewed_git_site(now, {"host-win-a": (self.GIT_PUBLISHER, "2.49.0")})
        store = SqlVulnerabilityStore()
        match = store.list_matches(site_id="site-a", limit=10)["items"][0]
        self.assertEqual(match["component_identity"]["mapping"]["reviewed_product"]["mapping_ref"],
                         "pmap-git-for-windows@r1")
        before = store.list_history(match_id=match["match_id"], limit=50)
        self.write_product_mappings(directory, revision=2)
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        after = store.list_matches(site_id="site-a", limit=10)["items"][0]
        self.assertEqual((after["match_status"], after["installed_version"], after["advisory_checksum"]),
                         (match["match_status"], match["installed_version"], match["advisory_checksum"]))
        history = store.list_history(match_id=match["match_id"], limit=50)
        self.assertEqual(len(history), len(before) + 1)
        self.assertEqual(after["component_identity"]["mapping"]["reviewed_product"]["mapping_ref"],
                         "pmap-git-for-windows@r2")
        self.assertEqual(after["evaluated_advisory_checksum"], match["advisory_checksum"])
        admin = self.admin()
        _, rita = self.ready_operator(admin, "rita", site="site-a", role="responder")
        (item,) = [entry for entry in self.body(rita, "/critical-exposures?site_id=site-a")["items"]
                   if entry["applicability"]["match_id"] == match["match_id"]]
        self.assertEqual(item["applicability"]["advisory"]["evidence_state"], "verified")
        self.assertEqual(item["software"]["observed_identity"]["mapping_ref"], "pmap-git-for-windows@r2")

    def test_a_pair_the_run_did_not_read_records_the_revision_that_decided_it(self) -> None:
        """A reconciliation that did not read an advisory records a revision only when one decided it."""

        from app.vulnerability_store import SqlVulnerabilityStore

        now = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=10)
        self.reviewed_git_site(now, {"host-win-a": (self.GIT_PUBLISHER, "2.49.0")})
        store = SqlVulnerabilityStore()
        match = store.list_matches(site_id="site-a", limit=10)["items"][0]
        self.assertEqual(match["match_status"], "affected")

        def reconcile_without_reading() -> dict[str, Any]:
            run_id = store.begin_run(trigger_type="manual", requested_by=None, site_id="site-a", asset_id=None,
                                     component_id=None, advisory_id=None, engine_version="oaw.vulnerabilities.v1",
                                     started_at=datetime.now(timezone.utc))
            # The run produced no pair and read no advisory, but the prior pair is in its scope.
            store.reconcile(run_id=run_id, matches=[], advisory_checksums={},
                            scope_advisory_ids=[match["advisory_id"]], scope_site_id="site-a",
                            evaluated_at=datetime.now(timezone.utc), component_identities={})
            return store.list_history(match_id=match["match_id"], limit=50)[0]

        # The run neither evaluated the component nor read the advisory: omission decides nothing, so
        # the pair, its resolution time and its history stay exactly as they were.
        history = store.list_history(match_id=match["match_id"], limit=50)
        self.assertEqual(reconcile_without_reading(), history[0])
        self.assertEqual(store.list_history(match_id=match["match_id"], limit=50), history)
        self.assertEqual(self.rows("SELECT match_status, resolved_at FROM vulnerability_matches WHERE match_id = :m",
                                   m=match["match_id"]), [{"match_status": "affected", "resolved_at": None}])
        # A withdrawal is decided by the revision the reconciliation read. (Withdrawal is set directly
        # here; the catalog import's own withdrawal path is covered by the advisory store tests.)
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE advisories SET current = FALSE WHERE advisory_id = :advisory_id"),
                               {"advisory_id": match["advisory_id"]})
        withdrawn = reconcile_without_reading()
        self.assertEqual(withdrawn["current_status"], "advisory-withdrawn")
        self.assertEqual(withdrawn["current_advisory_checksum"], match["advisory_checksum"])

        def resolved_at() -> Any:
            with self.database_engine.begin() as connection:
                return connection.execute(text("SELECT resolved_at FROM vulnerability_matches WHERE match_id = :id"),
                                          {"id": match["match_id"]}).scalar_one()

        first_resolved = resolved_at()
        self.assertIsNotNone(first_resolved)
        # The withdrawn record is replaced while it stays withdrawn: the new revision is recorded as
        # evaluated, and the pair keeps the time it was first resolved.
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE advisories SET checksum = :checksum WHERE advisory_id = :advisory_id"),
                               {"checksum": "f" * 64, "advisory_id": match["advisory_id"]})
        rewithdrawn = reconcile_without_reading()
        self.assertEqual((rewithdrawn["current_status"], rewithdrawn["current_advisory_checksum"],
                          rewithdrawn["previous_advisory_checksum"]),
                         ("advisory-withdrawn", "f" * 64, match["advisory_checksum"]))
        self.assertEqual(resolved_at(), first_resolved)

    # ------------------------------------------------- vulnerability lifecycle

    LIFECYCLE_A = "OAW-SYNTHETIC-2099-0101"
    LIFECYCLE_B = "OAW-SYNTHETIC-2099-0102"

    def lifecycle_advisory(self, record_id: str, *, severity: str = "high", fixed: str = "3.0.0",
                           name: str | None = None, ecosystem: str = "deb", platforms: list[str] | None = None,
                           cvss: float = 8.1, known_exploited: bool = False, title: str | None = None,
                           modified_at: str = "2026-12-01T00:00:00Z", aliases: list[str] | None = None
                           ) -> dict[str, Any]:
        """One controlled synthetic package advisory. It is not a real vulnerability."""

        from app.component_intelligence import build_purl

        # The matcher confirms a package only by its identifier; a name-only entry stays uncertain.
        affected: dict[str, Any] = {
            "ecosystem": ecosystem, "name": name or self.FIXTURE_PACKAGE,
            "identifier": build_purl(ecosystem=ecosystem, namespace=None, name=name or self.FIXTURE_PACKAGE),
            "ranges": [{"introduced": "1.0.0", "introduced_inclusive": True, "fixed": fixed,
                        "fixed_inclusive": False}], "fixed_versions": [fixed]}
        if platforms:
            affected["platforms"] = platforms
        return {"id": record_id, "aliases": aliases or [],
                "title": title or f"Controlled lifecycle advisory {record_id} (not a real vulnerability)",
                "summary": "Fictional range used only to exercise the vulnerability lifecycle.",
                "severity": severity, "cvss": cvss, "known_exploited": known_exploited,
                "published_at": "2026-11-01T00:00:00Z", "modified_at": modified_at, "affected": [affected],
                "references": [{"type": "advisory", "url": f"https://advisories.example.invalid/{record_id}"}]}

    def import_lifecycle_catalog(self, *advisories: dict[str, Any]) -> dict[str, str]:
        """Replace the controlled source's catalog; returns each record's current checksum."""

        from app.advisory_catalog import parse_catalog_bytes
        from app.advisory_store import SqlAdvisoryStore

        catalog, checksum = parse_catalog_bytes(json.dumps({
            "schema_version": "oaw.advisory-catalog.v1", "catalog_version": f"controlled-lifecycle-{uuid4().hex[:12]}",
            "source": {"name": "OpenAssetWatch Controlled Fixture", "version": "2026.1", "license": "Apache-2.0",
                       "provenance": "Controlled synthetic records for lifecycle tests; not real advisories."},
            "generated_at": "2026-12-01T00:00:00Z", "advisories": list(advisories)}).encode("utf-8"))
        SqlAdvisoryStore().import_catalog(catalog=catalog, checksum=checksum, imported_at=datetime.now(timezone.utc))
        return {row["source_record_id"]: row["checksum"]
                for row in self.rows("SELECT source_record_id, checksum FROM advisories WHERE current")}

    def lifecycle_defaults(self) -> tuple[dict[str, Any], dict[str, Any]]:
        return (self.lifecycle_advisory(self.LIFECYCLE_A, severity="medium", cvss=5.5),
                self.lifecycle_advisory(self.LIFECYCLE_B, severity="high", fixed="2.0.0"))

    def lifecycle_sites(self, *sites: str, advisories: tuple[dict[str, Any], ...] | None = None) -> datetime:
        """The controlled catalog, then a complete inventory with the package at 1.4.2 on each site."""

        now = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=30)
        self.import_lifecycle_catalog(*(advisories or self.lifecycle_defaults()))
        for site in sites:
            self.ingest_linux_packages(site, now, {self.FIXTURE_PACKAGE: "1.4.2"}, f"lin-{site}-lc-0")
            self.assertEqual(self.rows("SELECT canonical_identifier FROM asset_components WHERE site_id = :s",
                                       s=site), [{"canonical_identifier": f"pkg:deb/{self.FIXTURE_PACKAGE}"}])
        return now

    def advisory_id(self, record_id: str) -> str:
        return self.rows("SELECT advisory_id FROM advisories WHERE source_record_id = :r", r=record_id)[0]["advisory_id"]

    def pair_state(self, site: str, record_id: str) -> dict[str, Any]:
        """The stored match, its history and its vulnerable-component finding with its evidence."""

        from app.finding_store import finding_id_for_dedupe
        from app.findings import _dedupe_key

        (match,) = self.rows("SELECT vm.* FROM vulnerability_matches vm JOIN advisories a USING (advisory_id) "
                             "WHERE vm.site_id = :s AND a.source_record_id = :r", s=site, r=record_id)
        finding_id = finding_id_for_dedupe(_dedupe_key("vulnerable-component", "asset", site, match["match_id"]))
        return {
            "match": match,
            "history": self.rows("SELECT * FROM vulnerability_match_history WHERE match_id = :m ORDER BY history_id",
                                 m=match["match_id"]),
            "finding": self.rows("SELECT status, resolved_at, reopen_count, first_seen_at, severity, title, "
                                 "description, recommendation, resolution_basis FROM findings "
                                 "WHERE finding_id = :f", f=finding_id),
            "evidence": self.rows("SELECT evidence_ref, evidence_type, summary FROM finding_evidence "
                                  "WHERE finding_id = :f ORDER BY evidence_ref", f=finding_id),
        }

    def assert_pair_intact(self, before: dict[str, Any], after: dict[str, Any], label: Any) -> None:
        # The match row and its history are unchanged byte for byte. A site or asset finding
        # evaluation may refresh evaluation times of a finding, never its lifecycle or content.
        self.assertEqual(after, before, label)

    def test_an_advisory_scoped_run_never_changes_another_advisorys_pairs(self) -> None:
        """Advisory A runs at every scope leave B (same asset) and foreign sites intact; A still transitions."""

        from app.vulnerability_service import evaluate_vulnerabilities

        a, b = self.LIFECYCLE_A, self.LIFECYCLE_B
        self.lifecycle_sites("site-a", "site-b")
        for site in ("site-a", "site-b"):
            for record in (a, b):
                state = self.pair_state(site, record)
                self.assertEqual((state["match"]["match_status"], [f["status"] for f in state["finding"]]),
                                 ("affected", ["active"]), (site, record))
        advisory_a = self.advisory_id(a)
        (component,) = self.rows("SELECT component_id FROM asset_components WHERE site_id = 'site-a' "
                                 "AND normalized_name = :n", n=self.FIXTURE_PACKAGE)
        untouched = {key: self.pair_state(*key) for key in (("site-a", b), ("site-b", b), ("site-b", a))}
        scopes = ({"site_id": "site-a", "advisory_id": advisory_a},
                  {"site_id": "site-a", "asset_id": "host-linux-a", "advisory_id": advisory_a},
                  {"component_id": component["component_id"], "advisory_id": advisory_a})
        for scope in scopes:
            evaluate_vulnerabilities(trigger_type="admin-request", requested_by="unit-test", **scope)
            for key, before in untouched.items():
                self.assert_pair_intact(before, self.pair_state(*key), (scope, key))
            self.assertEqual(self.pair_state("site-a", a)["match"]["match_status"], "affected", scope)

        # Positive control: the replacement of A no longer names the package. An A run on site-a
        # resolves A there, and nothing else, not even A on the foreign site.
        default_a, default_b = self.lifecycle_defaults()
        checksums = self.import_lifecycle_catalog(
            self.lifecycle_advisory(a, severity="medium", cvss=5.5, name="oaw-other-lib"), default_b)
        moved_run = evaluate_vulnerabilities(trigger_type="admin-request", requested_by="unit-test",
                                             site_id="site-a", advisory_id=advisory_a)
        moved = self.pair_state("site-a", a)
        self.assertEqual(moved["match"]["match_status"], "not-affected")
        self.assertIsNotNone(moved["match"]["resolved_at"])
        self.assertEqual((moved["history"][-1]["current_status"], moved["history"][-1]["current_advisory_checksum"],
                          moved["history"][-1]["evaluation_run_id"]),
                         ("not-affected", checksums[a], moved_run.run_id))
        self.assertEqual([f["status"] for f in moved["finding"]], ["resolved"])
        # The earlier revision's range and fixed version are not kept beside the new recorded revision.
        self.assertEqual((moved["match"]["affected_range"], moved["match"]["fixed_version"]), (None, None))
        for key, before in untouched.items():
            self.assert_pair_intact(before, self.pair_state(*key), ("positive control", key))

        # A full-catalog run for A alone reaches A on every site, and still not B.
        evaluate_vulnerabilities(trigger_type="admin-request", requested_by="unit-test", advisory_id=advisory_a)
        foreign = self.pair_state("site-b", a)
        self.assertEqual((foreign["match"]["match_status"], foreign["history"][-1]["current_advisory_checksum"]),
                         ("not-affected", checksums[a]))
        self.assertEqual([f["status"] for f in foreign["finding"]], ["resolved"])
        for key in (("site-a", b), ("site-b", b)):
            self.assert_pair_intact(untouched[key], self.pair_state(*key), ("full catalog", key))
        self.assertEqual(self.pair_state("site-a", a)["history"], moved["history"])

    def test_unread_or_unevaluated_evidence_never_changes_a_pair(self) -> None:
        """No component read, a bounded read without B, and a replacement between read and reconcile."""

        from app.advisory_store import SqlAdvisoryStore
        from app.vulnerability_service import evaluate_vulnerabilities
        from app.vulnerability_store import SqlVulnerabilityStore

        a, b = self.LIFECYCLE_A, self.LIFECYCLE_B
        self.lifecycle_sites("site-a")
        before = {record: self.pair_state("site-a", record) for record in (a, b)}

        # 1. The run evaluated no component: nothing it did not see can change.
        with patch.object(SqlVulnerabilityStore, "components_for_matching", return_value=[]):
            evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        for record in (a, b):
            self.assert_pair_intact(before[record], self.pair_state("site-a", record), ("no component", record))

        # 2. The run read no entry of B: B's pair is not decided by it.
        original_read = SqlAdvisoryStore.list_advisories_for_matching

        def without_b(store: Any, **kwargs: Any) -> list[dict[str, Any]]:
            return [row for row in original_read(store, **kwargs) if row.get("source_record_id") != b]

        with patch.object(SqlAdvisoryStore, "list_advisories_for_matching", without_b):
            evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        self.assert_pair_intact(before[b], self.pair_state("site-a", b), "unread advisory")
        self.assertEqual(self.pair_state("site-a", a)["history"], before[a]["history"])

        # 3. The run read a revision of A that no longer names the package, but A was replaced again
        # (back to the original) before the run reconciled: its conclusion is about a superseded
        # revision and never applies.
        default_a, default_b = self.lifecycle_defaults()
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, severity="medium", cvss=5.5, name="oaw-other-lib"),
                                      default_b)
        original_reconcile = SqlVulnerabilityStore.reconcile
        rotated: list[dict[str, str]] = []

        def rotating(store: Any, **kwargs: Any) -> int:
            rotated.append(self.import_lifecycle_catalog(default_a, default_b))
            return original_reconcile(store, **kwargs)

        with patch.object(SqlVulnerabilityStore, "reconcile", rotating):
            evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        self.assertEqual(len(rotated), 1)
        state = self.pair_state("site-a", a)
        self.assertEqual((state["match"]["match_status"], state["match"]["resolved_at"]), ("affected", None))
        self.assertEqual(state["history"], before[a]["history"])
        self.assertEqual([f["status"] for f in state["finding"]], ["active"])
        # B was read and evaluated again: its evaluation time moves, its lifecycle does not.
        after_b = self.pair_state("site-a", b)
        self.assertEqual((after_b["match"]["match_status"], after_b["match"]["resolved_at"], after_b["history"]),
                         (before[b]["match"]["match_status"], before[b]["match"]["resolved_at"], before[b]["history"]))

        # 4. The run read a revision of A under which the package is fixed, so the run produced a
        # `fixed` match for it; A was replaced again (back to the original) before the run
        # reconciled. A produced outcome about a superseded revision never applies either.
        settled_a = self.pair_state("site-a", a)
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, severity="medium", cvss=5.5, fixed="1.4.0"),
                                      default_b)
        rotated.clear()
        produced: list[str] = []

        def rotating_after_matching(store: Any, **kwargs: Any) -> int:
            produced.extend(match.match_status for match in kwargs["matches"]
                            if match.match_id == settled_a["match"]["match_id"])
            rotated.append(self.import_lifecycle_catalog(default_a, default_b))
            return original_reconcile(store, **kwargs)

        with patch.object(SqlVulnerabilityStore, "reconcile", rotating_after_matching):
            evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        self.assertEqual((len(rotated), produced), (1, ["fixed"]))
        state = self.pair_state("site-a", a)
        self.assertEqual((state["match"]["match_status"], state["match"]["resolved_at"],
                          state["match"]["fixed_version"]), ("affected", None, "3.0.0"))
        self.assertEqual(state["history"], settled_a["history"])
        self.assertEqual([f["status"] for f in state["finding"]], ["active"])

    def test_removal_is_decided_on_the_component_state_after_a_concurrent_reobservation(self) -> None:
        """A run reading a removal while an uncommitted inventory re-observes the component waits for it."""

        self.assert_reobservation_blocks_removal(reactivate_component=True)

    def test_removal_is_decided_on_native_presence_committed_after_the_run_began(self) -> None:
        """An older native observation locks the component, leaves it inactive and restores only presence."""

        self.assert_reobservation_blocks_removal(reactivate_component=False)

    def test_removal_is_read_after_the_locks_whatever_the_database_default_isolation(self) -> None:
        """Under a REPEATABLE READ database default the run still sees presence committed while it waited."""

        self.assert_reobservation_blocks_removal(reactivate_component=False, default_isolation="REPEATABLE READ")

    def assert_reobservation_blocks_removal(self, *, reactivate_component: bool,
                                            default_isolation: str | None = None) -> None:
        from app.database import get_engine
        from app.vulnerability_service import evaluate_vulnerabilities

        a, b = self.LIFECYCLE_A, self.LIFECYCLE_B
        self.lifecycle_sites("site-a")
        (component,) = self.rows("SELECT component_id FROM asset_components WHERE site_id = 'site-a' "
                                 "AND normalized_name = :n", n=self.FIXTURE_PACKAGE)
        # A committed removal: a complete inventory deactivated the component and its native presence.
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE asset_components SET active = FALSE WHERE component_id = :c"),
                               {"c": component["component_id"]})
            connection.execute(text("UPDATE component_source_presence SET active = FALSE, not_observed_at = NOW() "
                                    "WHERE component_id = :c"), {"c": component["component_id"]})
        if default_isolation is not None:
            # This test's own disposable database; new connections, the product's included, start with it.
            self.assertIn(default_isolation, {"REPEATABLE READ", "SERIALIZABLE"})
            with self.admin_engine.connect() as connection:
                connection.exec_driver_sql(f'ALTER DATABASE "{self.database_name}" '
                                           f"SET default_transaction_isolation TO '{default_isolation.lower()}'")
            get_engine().dispose()
            self.assertEqual(self.rows("SELECT current_setting('default_transaction_isolation') AS level")[0]["level"],
                             default_isolation.lower())
        before = {record: self.pair_state("site-a", record) for record in (a, b)}
        errors: list[BaseException] = []

        def run() -> None:
            try:
                evaluate_vulnerabilities(trigger_type="manual", site_id="site-a", update_findings=False)
            except BaseException as exc:  # noqa: BLE001 - reported below
                errors.append(exc)

        # A later inventory observes the component again; it has not committed when the run decides.
        reobservation = self.database_engine.connect()
        transaction = reobservation.begin()
        try:
            # Native ingestion locks every observed component row before writing its presence.
            reobservation.execute(text("SELECT 1 FROM asset_components WHERE component_id = :c FOR UPDATE"),
                                  {"c": component["component_id"]})
            if reactivate_component:
                reobservation.execute(text("UPDATE asset_components SET active = TRUE WHERE component_id = :c"),
                                      {"c": component["component_id"]})
            reobservation.execute(text("UPDATE component_source_presence SET active = TRUE, not_observed_at = NULL "
                                       "WHERE component_id = :c"), {"c": component["component_id"]})
            thread = threading.Thread(target=run)
            thread.start()
            deadline = time.monotonic() + 30
            while thread.is_alive() and time.monotonic() < deadline:
                # The run waits on a lock in this test's database (other suites may share the server).
                if self.rows("SELECT 1 FROM pg_locks WHERE NOT granted AND database = "
                             "(SELECT oid FROM pg_database WHERE datname = current_database()) LIMIT 1"):
                    break
                time.sleep(0.05)
            transaction.commit()
        finally:
            reobservation.close()
        thread.join(120)
        self.assertEqual(errors, [])
        for record in (a, b):
            after = self.pair_state("site-a", record)
            self.assertEqual((after["match"]["match_status"], after["match"]["resolved_at"], after["history"]),
                             (before[record]["match"]["match_status"], None, before[record]["history"]), record)

    def test_a_removal_decided_without_any_known_revision_keeps_no_entry_details(self) -> None:
        """Unknown evaluated and deciding revisions are not the same revision."""

        from app.advisory_store import SqlAdvisoryStore
        from app.vulnerability_service import evaluate_vulnerabilities

        a = self.LIFECYCLE_A
        self.lifecycle_sites("site-a")
        legacy = self.pair_state("site-a", a)["match"]
        self.assertEqual(legacy["fixed_version"], "3.0.0")
        with self.database_engine.begin() as connection:
            # A pair recorded before evaluation records existed, and a committed removal.
            connection.execute(text("DELETE FROM vulnerability_match_history WHERE match_id = :m"),
                               {"m": legacy["match_id"]})
            connection.execute(text("UPDATE asset_components SET active = FALSE WHERE component_id = :c"),
                               {"c": legacy["component_id"]})
            connection.execute(text("UPDATE component_source_presence SET active = FALSE, not_observed_at = NOW() "
                                    "WHERE component_id = :c"), {"c": legacy["component_id"]})
        original_read = SqlAdvisoryStore.list_advisories_for_matching

        def without_a(store: Any, **kwargs: Any) -> list[dict[str, Any]]:
            return [row for row in original_read(store, **kwargs) if row.get("source_record_id") != a]

        with patch.object(SqlAdvisoryStore, "list_advisories_for_matching", without_a):
            evaluate_vulnerabilities(trigger_type="manual", site_id="site-a", update_findings=False)
        state = self.pair_state("site-a", a)
        self.assertEqual((state["match"]["match_status"], state["match"]["affected_range"],
                          state["match"]["fixed_version"]), ("not-affected", None, None))
        self.assertIsNotNone(state["match"]["resolved_at"])
        # The removal names the revision current when it is applied (a removal holds for every revision); the
        # entry details of the revision nobody evaluated are still not kept.
        (current_checksum,) = self.rows("SELECT checksum FROM advisories WHERE source_record_id = :r", r=a)
        self.assertEqual([(row["current_status"], row["current_advisory_checksum"]) for row in state["history"]],
                         [("not-affected", current_checksum["checksum"])])
        self.assertIsNone(state["history"][-1]["snapshot_json"]["fixed_version"])

    def test_a_removal_decided_after_the_read_revision_was_replaced_records_the_current_revision(self) -> None:
        """Removal does not depend on the revision the run read; a superseded one is not recorded as deciding."""

        from app.vulnerability_service import evaluate_vulnerabilities
        from app.vulnerability_store import SqlVulnerabilityStore

        a = self.LIFECYCLE_A
        default_a, default_b = self.lifecycle_defaults()
        self.import_lifecycle_catalog(default_a, default_b)
        # Another, unaffected package stays installed, so the run reads the advisories.
        self.ingest_linux_packages("site-a", datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=30),
                                   {self.FIXTURE_PACKAGE: "1.4.2", "oaw-unrelated-tool": "1.0.0"}, "lin-site-a-lc-rr")
        before = self.pair_state("site-a", a)
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE asset_components SET active = FALSE WHERE component_id = :c"),
                               {"c": before["match"]["component_id"]})
            connection.execute(text("UPDATE component_source_presence SET active = FALSE, not_observed_at = NOW() "
                                    "WHERE component_id = :c"), {"c": before["match"]["component_id"]})
        original_reconcile = SqlVulnerabilityStore.reconcile
        replaced: list[dict[str, str]] = []

        def replacing(store: Any, **kwargs: Any) -> int:
            # The run read the evaluated revision; A is replaced before it reconciles.
            replaced.append(self.import_lifecycle_catalog(
                self.lifecycle_advisory(a, severity="medium", cvss=5.5, fixed="4.0.0"), default_b))
            return original_reconcile(store, **kwargs)

        with patch.object(SqlVulnerabilityStore, "reconcile", replacing):
            evaluate_vulnerabilities(trigger_type="manual", site_id="site-a", update_findings=False)
        self.assertEqual(len(replaced), 1)
        # The run read A's evaluated revision, so the read and the stored record agree.
        self.assertEqual(before["history"][-1]["current_advisory_checksum"],
                         self.rows("SELECT previous_advisory_checksum FROM vulnerability_match_history "
                                   "WHERE match_id = :m ORDER BY history_id DESC LIMIT 1",
                                   m=before["match"]["match_id"])[0]["previous_advisory_checksum"])
        state = self.pair_state("site-a", a)
        self.assertEqual((state["match"]["match_status"], state["match"]["affected_range"],
                          state["match"]["fixed_version"]), ("not-affected", None, None))
        self.assertEqual(state["history"][:-1], before["history"])
        # A removal holds for every revision, so it is recorded against the revision current when it is applied
        # (under the catalog lock): the replacement, never the superseded revision the run read.
        self.assertEqual((state["history"][-1]["current_status"], state["history"][-1]["current_advisory_checksum"]),
                         ("not-affected", replaced[0][a]))
        self.assertNotEqual(replaced[0][a], before["history"][-1]["current_advisory_checksum"])

    def test_a_pair_is_decided_only_for_a_component_the_run_evaluated_or_that_was_removed(self) -> None:
        """A component the run did not read, and an active one without presence, are not removals."""

        from app.advisory_store import SqlAdvisoryStore
        from app.vulnerability_service import evaluate_vulnerabilities
        from app.vulnerability_store import SqlVulnerabilityStore

        a, b = self.LIFECYCLE_A, self.LIFECYCLE_B
        self.import_lifecycle_catalog(*self.lifecycle_defaults())
        # Another, unaffected package stays installed, so every run reads the advisories.
        self.ingest_linux_packages("site-a", datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=30),
                                   {self.FIXTURE_PACKAGE: "1.4.2", "oaw-unrelated-tool": "1.0.0"}, "lin-site-a-lc-ev")
        before = {record: self.pair_state("site-a", record) for record in (a, b)}
        component_id = before[a]["match"]["component_id"]

        # 1. The run read both advisories but not this component. A bounded component read raises
        # on overflow rather than truncating; this guards the rule, not a reachable truncation: a
        # component the run did not evaluate and that was not removed keeps both of its pairs.
        original_components = SqlVulnerabilityStore.components_for_matching

        def without_component(store: Any, **kwargs: Any) -> list[dict[str, Any]]:
            return [row for row in original_components(store, **kwargs) if row["component_id"] != component_id]

        with patch.object(SqlVulnerabilityStore, "components_for_matching", without_component):
            evaluate_vulnerabilities(trigger_type="manual", site_id="site-a", update_findings=False)
        for record in (a, b):
            self.assert_pair_intact(before[record], self.pair_state("site-a", record), ("not evaluated", record))

        # 2. The component is active with no native presence, and the run did not read A: an active
        # component is not removed, so A's pair is not decided.
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE component_source_presence SET active = FALSE, not_observed_at = NOW() "
                                    "WHERE component_id = :c"), {"c": component_id})
        original_read = SqlAdvisoryStore.list_advisories_for_matching

        def without_a(store: Any, **kwargs: Any) -> list[dict[str, Any]]:
            return [row for row in original_read(store, **kwargs) if row.get("source_record_id") != a]

        with patch.object(SqlAdvisoryStore, "list_advisories_for_matching", without_a):
            evaluate_vulnerabilities(trigger_type="manual", site_id="site-a", update_findings=False)
        self.assert_pair_intact(before[a], self.pair_state("site-a", a), "active component, unread advisory")

    def test_a_kev_prioritized_finding_keeps_its_committed_content_while_its_revision_is_pending(self) -> None:
        """A replaced advisory drops its KEV alias; until reevaluation the committed KEV finding stays as it was."""

        import hashlib
        from pathlib import Path

        from app.finding_service import evaluate_findings
        from app.kev_catalog import canonical_kev_bytes, normalize_cisa_kev_catalog, parse_cisa_kev_bytes
        from app.kev_store import import_kev_catalog

        a = self.LIFECYCLE_A
        now = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=30)
        fixture = Path(__file__).resolve().parent / "fixtures" / "cisa-kev" / "catalog-v1.json"
        kev = normalize_cisa_kev_catalog(parse_cisa_kev_bytes(fixture.read_bytes()))
        cve = kev.records[0].cve_id
        _, default_b = self.lifecycle_defaults()
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, aliases=[cve], known_exploited=True), default_b)
        # The active KEV catalog correlates the advisory's exact CVE alias when it is imported.
        with self.database_engine.begin() as connection:
            import_kev_catalog(connection, catalog=kev, checksum=hashlib.sha256(canonical_kev_bytes(kev)).hexdigest(),
                               imported_at=now, catalog_sequence=1, source_digest="c" * 64,
                               provenance={"source": kev.source.model_dump(mode="json")})
        self.ingest_linux_packages("site-a", now, {self.FIXTURE_PACKAGE: "1.4.2"}, "lin-site-a-lc-kev")
        committed = self.pair_state("site-a", a)
        (finding,) = committed["finding"]
        self.assertEqual((finding["status"], finding["title"]), ("active", "KEV-prioritized vulnerable component"))
        self.assertTrue(any(row["evidence_type"].startswith("kev-prioritization") for row in committed["evidence"]),
                        committed["evidence"])

        # The replacement no longer declares the CVE; the pair is not reevaluated yet.
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, title="Replacement lifecycle record "
                                                                       "(not a real vulnerability)"), default_b)
        from app.finding_store import finding_id_for_dedupe
        from app.findings import _dedupe_key
        from app.vulnerability_store import SqlVulnerabilityStore

        (pending,) = [item for item in SqlVulnerabilityStore().list_matches(site_id="site-a", limit=10)["items"]
                      if item["match_id"] == committed["match"]["match_id"]]
        self.assertEqual(pending["advisory_evidence_state"], "pending-reevaluation")
        finding_id = finding_id_for_dedupe(_dedupe_key("vulnerable-component", "asset", "site-a",
                                                       committed["match"]["match_id"]))

        def last_run() -> str:
            return self.rows("SELECT last_evaluation_run_id FROM findings WHERE finding_id = :f",
                             f=finding_id)[0]["last_evaluation_run_id"]

        committed_run = last_run()
        evaluate_findings(trigger_type="manual", requested_by="unit-test", site_id="site-a")
        # The finding was evaluated again from the pending evidence, and kept what was committed.
        self.assertNotEqual(last_run(), committed_run)
        kept = self.pair_state("site-a", a)
        self.assertEqual(kept["finding"], committed["finding"])
        self.assertEqual(kept["evidence"], committed["evidence"])
        # It records why its evidence is not current, and its KEV citations are not presented as current.
        self.assertEqual(self.rows("SELECT evidence_state FROM findings WHERE finding_id = :f", f=finding_id),
                         [{"evidence_state": "advisory-pending-reevaluation"}])
        freshness = self.rows("SELECT evidence_type, freshness FROM finding_evidence WHERE finding_id = :f "
                              "ORDER BY evidence_ref", f=finding_id)
        self.assertTrue(any(row["evidence_type"].startswith("kev-prioritization") for row in freshness))
        for row in freshness:
            if row["evidence_type"].startswith("kev-prioritization"):
                self.assertEqual(row["freshness"], "unknown")
        # The next evaluation of the current revision verifies it again.
        self.reevaluate(a)
        self.assertEqual(self.rows("SELECT evidence_state FROM findings WHERE finding_id = :f", f=finding_id),
                         [{"evidence_state": "verified"}])

    def test_a_failed_run_changes_nothing_and_its_retry_applies_once(self) -> None:
        from app.vulnerability_service import evaluate_vulnerabilities

        a, b = self.LIFECYCLE_A, self.LIFECYCLE_B
        self.lifecycle_sites("site-a")
        _, default_b = self.lifecycle_defaults()
        checksums = self.import_lifecycle_catalog(
            self.lifecycle_advisory(a, severity="medium", cvss=5.5, name="oaw-other-lib"), default_b)
        before = {record: self.pair_state("site-a", record) for record in (a, b)}
        with patch("app.kev_store.refresh_match_priority_factors", side_effect=RuntimeError("injected failure")):
            with self.assertRaises(RuntimeError):
                evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        self.assertEqual(self.rows("SELECT status, error_code FROM vulnerability_evaluation_runs "
                                   "ORDER BY started_at DESC LIMIT 1"),
                         [{"status": "failed", "error_code": "RuntimeError"}])
        for record in (a, b):
            self.assert_pair_intact(before[record], self.pair_state("site-a", record), ("failed", record))
        retry = evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        moved = self.pair_state("site-a", a)
        self.assertEqual(len(moved["history"]), len(before[a]["history"]) + 1)
        self.assertEqual((moved["history"][-1]["current_status"], moved["history"][-1]["evaluation_run_id"],
                          moved["history"][-1]["current_advisory_checksum"]),
                         ("not-affected", retry.run_id, checksums[a]))
        self.assertEqual([f["status"] for f in moved["finding"]], ["resolved"])
        # A second retry is a replay: no event, and the first resolution time is kept.
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        replayed = self.pair_state("site-a", a)
        self.assertEqual((replayed["history"], replayed["match"]["resolved_at"], replayed["finding"]),
                         (moved["history"], moved["match"]["resolved_at"], moved["finding"]))
        self.assertEqual(self.pair_state("site-a", b)["history"], before[b]["history"])

    def test_concurrent_advisory_runs_each_decide_only_their_own_advisory(self) -> None:
        from app.vulnerability_service import evaluate_vulnerabilities
        from app.vulnerability_store import SqlVulnerabilityStore

        a, b = self.LIFECYCLE_A, self.LIFECYCLE_B
        self.lifecycle_sites("site-a")
        checksums = self.import_lifecycle_catalog(
            self.lifecycle_advisory(a, severity="medium", cvss=5.5, name="oaw-other-lib"),
            self.lifecycle_advisory(b, severity="high", fixed="2.0.0", name="oaw-other-lib"))
        before = {record: self.pair_state("site-a", record) for record in (a, b)}
        barrier = threading.Barrier(2, timeout=60)
        original = SqlVulnerabilityStore.reconcile
        results: dict[str, Any] = {}
        errors: list[BaseException] = []

        def gated(store: Any, **kwargs: Any) -> int:
            barrier.wait()  # both runs have read before either reconciles
            return original(store, **kwargs)

        def run(record: str) -> None:
            try:
                results[record] = evaluate_vulnerabilities(trigger_type="manual", site_id="site-a",
                                                           advisory_id=self.advisory_id(record), update_findings=False)
            except BaseException as exc:  # noqa: BLE001 - reported below
                errors.append(exc)

        with patch.object(SqlVulnerabilityStore, "reconcile", gated):
            threads = [threading.Thread(target=run, args=(record,)) for record in (a, b)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(120)
        self.assertEqual(errors, [])
        for record in (a, b):
            state = self.pair_state("site-a", record)
            self.assertEqual(len(state["history"]), len(before[record]["history"]) + 1, record)
            self.assertEqual((state["history"][-1]["current_status"], state["history"][-1]["evaluation_run_id"],
                              state["history"][-1]["current_advisory_checksum"]),
                             ("not-affected", results[record].run_id, checksums[record]), record)
        # A delayed writer that read before both runs changes nothing.
        settled = {record: self.pair_state("site-a", record) for record in (a, b)}
        earliest = min(result.started_at for result in results.values())
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a", now=earliest - timedelta(minutes=1),
                                 update_findings=False)
        for record in (a, b):
            self.assertEqual(self.pair_state("site-a", record)["match"], settled[record]["match"], record)
            self.assertEqual(self.pair_state("site-a", record)["history"], settled[record]["history"], record)

    def test_an_advisory_without_entries_for_the_component_is_read_evidence(self) -> None:
        """The replacement of A only names another ecosystem: the run still read A's revision."""

        from app.advisory_store import SqlAdvisoryStore
        from app.vulnerability_service import evaluate_vulnerabilities

        a, b = self.LIFECYCLE_A, self.LIFECYCLE_B
        self.lifecycle_sites("site-a")
        _, default_b = self.lifecycle_defaults()
        checksums = self.import_lifecycle_catalog(
            self.lifecycle_advisory(a, severity="medium", cvss=5.5, ecosystem="npm", name="oaw-other-lib"), default_b)
        before_b = self.pair_state("site-a", b)
        evaluate_vulnerabilities(trigger_type="admin-request", site_id="site-a", advisory_id=self.advisory_id(a))
        state = self.pair_state("site-a", a)
        self.assertEqual((state["match"]["match_status"], state["history"][-1]["current_advisory_checksum"]),
                         ("not-affected", checksums[a]))
        self.assert_pair_intact(before_b, self.pair_state("site-a", b), "other ecosystem")
        # The catalog activation's own read includes the revision of an advisory without entries.
        rows = SqlAdvisoryStore().list_advisories_for_matching(advisory_ids=[self.advisory_id(a)],
                                                                ecosystems=["deb"], revision_heads_for=[self.advisory_id(a)])
        self.assertEqual([(row["advisory_id"], row["checksum"], row["affected_id"]) for row in rows],
                         [(self.advisory_id(a), checksums[a], None)])
        self.assertEqual(SqlAdvisoryStore().list_advisories_for_matching(advisory_ids=[self.advisory_id(a)],
                                                                         ecosystems=["deb"]), [])

    def test_a_revision_head_read_returns_no_entry_of_another_ecosystem(self) -> None:
        """A head row carries no entry: entries of an ecosystem not read stay out of the read."""

        from app.advisory_store import SqlAdvisoryStore

        a = self.LIFECYCLE_A
        _, default_b = self.lifecycle_defaults()
        checksums = self.import_lifecycle_catalog(
            self.lifecycle_advisory(a, ecosystem="npm", name="oaw-other-lib"), default_b)
        advisory_a = self.advisory_id(a)
        heads = SqlAdvisoryStore().list_advisories_for_matching(advisory_ids=[advisory_a], ecosystems=["deb"],
                                                                 revision_heads_for=[advisory_a])
        self.assertEqual([(row["advisory_id"], row["checksum"], row["affected_id"]) for row in heads],
                         [(advisory_a, checksums[a], None)])
        npm = SqlAdvisoryStore().list_advisories_for_matching(advisory_ids=[advisory_a], ecosystems=["npm"],
                                                               revision_heads_for=[advisory_a])
        self.assertEqual([(row["advisory_id"], row["ecosystem"]) for row in npm], [(advisory_a, "npm")])

    def resolution_events(self, site: str, match_id: str) -> list[datetime]:
        """Each resolution of the match's vulnerable-component finding, from its resolution evidence."""

        from app.finding_store import finding_id_for_dedupe
        from app.findings import _dedupe_key

        finding_id = finding_id_for_dedupe(_dedupe_key("vulnerable-component", "asset", site, match_id))
        return [row["resolved_at"] for row in self.rows(
            "SELECT DISTINCT resolved_at FROM finding_resolution_evidence WHERE finding_id = :f ORDER BY resolved_at",
            f=finding_id)]

    def test_a_resolved_episode_keeps_its_first_resolution_time_on_the_matched_path(self) -> None:
        """Fixed, replayed, not affected, version unknown, fixed again, reopened, resolved, withdrawn."""

        from app.vulnerability_service import evaluate_vulnerabilities

        a = self.LIFECYCLE_A
        single = (self.lifecycle_advisory(a, severity="medium", cvss=5.5),)
        start = self.lifecycle_sites("site-a", advisories=single)

        def ingest(version: str, minutes: int) -> dict[str, Any]:
            self.ingest_linux_packages("site-a", start + timedelta(minutes=minutes), {self.FIXTURE_PACKAGE: version},
                                       f"lin-site-a-lc-{minutes}")
            return self.pair_state("site-a", a)

        fixed = ingest("3.0.0", 1)
        first = fixed["match"]["resolved_at"]
        first_finding = fixed["finding"][0]["resolved_at"]
        self.assertEqual((fixed["match"]["match_status"], fixed["finding"][0]["status"]), ("fixed", "resolved"))
        self.assertIsNotNone(first)

        def assert_episode(label: str, status: str, history: int) -> dict[str, Any]:
            state = self.pair_state("site-a", a)
            self.assertEqual((state["match"]["match_status"], state["match"]["resolved_at"]), (status, first), label)
            self.assertEqual(len(state["history"]), history, label)
            self.assertEqual((state["finding"][0]["status"], state["finding"][0]["resolved_at"],
                              state["finding"][0]["reopen_count"]), ("resolved", first_finding, 0), label)
            return state

        count = len(fixed["history"])
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        assert_episode("repeated fixed evaluation", "fixed", count)
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a", now=first - timedelta(seconds=1))
        assert_episode("delayed replay", "fixed", count)
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, severity="medium", cvss=5.5, platforms=["windows"]))
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        assert_episode("fixed to not affected", "not-affected", count + 1)
        self.import_lifecycle_catalog(*single)
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE asset_components SET version = NULL, normalized_version = NULL "
                                    "WHERE site_id = 'site-a' AND normalized_name = :n"), {"n": self.FIXTURE_PACKAGE})
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        assert_episode("missing version evidence", "version-unknown", count + 2)
        ingest("3.0.0", 2)
        assert_episode("fixed again after uncertainty", "fixed", count + 3)
        # The replacement no longer names the package: the pair leaves the run's matches (stale path).
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, severity="medium", cvss=5.5, name="oaw-other-lib"))
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        assert_episode("no longer named", "not-affected", count + 4)
        self.import_lifecycle_catalog(*single)
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        assert_episode("named again", "fixed", count + 5)

        reopened = ingest("1.4.2", 3)
        self.assertEqual((reopened["match"]["match_status"], reopened["match"]["resolved_at"]), ("affected", None))
        self.assertEqual((reopened["finding"][0]["status"], reopened["finding"][0]["resolved_at"],
                          reopened["finding"][0]["reopen_count"]), ("active", None, 1))
        resolved = ingest("3.0.0", 4)
        second = resolved["match"]["resolved_at"]
        self.assertEqual(resolved["match"]["match_status"], "fixed")
        self.assertGreater(second, first)
        self.assertEqual((resolved["finding"][0]["status"], resolved["finding"][0]["reopen_count"]), ("resolved", 1))
        self.assertGreater(resolved["finding"][0]["resolved_at"], first_finding)
        second_finding = resolved["finding"][0]["resolved_at"]
        # Withdrawal of the advisory during the resolved episode is not a new resolution.
        self.import_lifecycle_catalog(self.lifecycle_advisory(self.LIFECYCLE_B, name="oaw-other-lib"))
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        withdrawn = self.pair_state("site-a", a)
        self.assertEqual((withdrawn["match"]["match_status"], withdrawn["match"]["resolved_at"]),
                         ("advisory-withdrawn", second))
        self.assertEqual(withdrawn["finding"][0]["resolved_at"], second_finding)
        self.assertEqual([row["current_status"] for row in withdrawn["history"]],
                         ["affected", "fixed", "not-affected", "version-unknown", "fixed", "not-affected", "fixed",
                          "affected", "fixed", "advisory-withdrawn"])
        # Finding events: two resolutions and one reopening, never one per evaluation.
        self.assertEqual(self.resolution_events("site-a", withdrawn["match"]["match_id"]),
                         [first_finding, second_finding])
        self.assertEqual(withdrawn["finding"][0]["reopen_count"], 1)

    def test_a_resolved_episode_keeps_its_first_resolution_time_on_the_stale_path(self) -> None:
        """One Windows Git component: fixed, mapping withdrawn (uncertain on the stale path), restored,
        reopened by a replacement revision and resolved again."""

        from app.advisory_store import SqlAdvisoryStore
        from app.finding_store import finding_id_for_dedupe
        from app.findings import _dedupe_key
        from app.vulnerability_service import evaluate_vulnerabilities

        def git_entry(fixed: str) -> list[dict[str, Any]]:
            return [{"ecosystem": "generic", "name": "git", "vendor": "git-scm",
                     "ranges": [{"introduced": "2.0.0", "introduced_inclusive": True, "fixed": fixed,
                                 "fixed_inclusive": False}], "fixed_versions": [fixed]}]

        def revise(fixed: str) -> None:
            catalog, checksum = self.synthetic_git_catalog(git_entry(fixed),
                                                           catalog_version=f"controlled-{fixed}-{uuid4().hex[:8]}")
            SqlAdvisoryStore().import_catalog(catalog=catalog, checksum=checksum,
                                              imported_at=datetime.now(timezone.utc))
            evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")

        def git_state() -> dict[str, Any]:
            (match,) = self.rows("SELECT * FROM vulnerability_matches WHERE site_id = 'site-a'")
            finding_id = finding_id_for_dedupe(_dedupe_key("vulnerable-component", "asset", "site-a",
                                                           match["match_id"]))
            return {"match": match,
                    "history": self.rows("SELECT current_status FROM vulnerability_match_history "
                                         "WHERE match_id = :m ORDER BY history_id", m=match["match_id"]),
                    "finding": self.rows("SELECT status, resolved_at, reopen_count FROM findings "
                                         "WHERE finding_id = :f", f=finding_id)[0]}

        now = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=10)
        directory = self.reviewed_git_site(now, {"host-win-a": (self.GIT_PUBLISHER, "2.49.1")}, git_entry("2.49.2"))
        self.assertEqual(git_state()["match"]["match_status"], "affected")
        revise("2.49.1")
        fixed = git_state()
        first = fixed["match"]["resolved_at"]
        self.assertEqual((fixed["match"]["match_status"], fixed["finding"]["status"]), ("fixed", "resolved"))
        self.assertIsNotNone(first)
        with open(os.path.join(directory, "product-mappings.json"), "w", encoding="utf-8") as handle:
            json.dump({"schema_version": "oaw.product-mappings.v1", "catalog_version": "controlled-r3",
                       "mappings": []}, handle)
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        uncertain = git_state()
        self.assertEqual((uncertain["match"]["match_status"], uncertain["match"]["resolved_at"]),
                         ("identity-uncertain", first))
        self.assertEqual(uncertain["finding"], fixed["finding"])
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        self.assertEqual(git_state()["history"], uncertain["history"])
        self.assertEqual(git_state()["match"]["resolved_at"], first)
        self.write_product_mappings(directory)
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        restored = git_state()
        self.assertEqual((restored["match"]["match_status"], restored["match"]["resolved_at"]), ("fixed", first))
        self.assertEqual(restored["finding"], fixed["finding"])
        revise("2.49.2")
        reopened = git_state()
        self.assertEqual((reopened["match"]["match_status"], reopened["match"]["resolved_at"]), ("affected", None))
        self.assertEqual((reopened["finding"]["status"], reopened["finding"]["reopen_count"]), ("active", 1))
        revise("2.49.1")
        resolved = git_state()
        self.assertEqual(resolved["match"]["match_status"], "fixed")
        self.assertGreater(resolved["match"]["resolved_at"], first)
        self.assertEqual((resolved["finding"]["status"], resolved["finding"]["reopen_count"]), ("resolved", 1))
        self.assertEqual([row["current_status"] for row in resolved["history"]],
                         ["affected", "fixed", "identity-uncertain", "fixed", "affected", "fixed"])
        self.assertEqual(self.resolution_events("site-a", resolved["match"]["match_id"]),
                         [fixed["finding"]["resolved_at"], resolved["finding"]["resolved_at"]])

    def vulnerability_page(self, principal: Browser, query: str = "") -> dict[str, Any]:
        from app.vulnerability_contracts import VulnerabilityMatchResponse

        page = self.body(principal, "/vulnerabilities?site_id=site-a&limit=200" + query)
        for item in page["items"]:
            self.assertEqual(set(item), set(VulnerabilityMatchResponse.model_fields), query)
        self.assertEqual(page["total"], len(page["items"]), query)
        return page

    def test_protected_vulnerability_reads_publish_only_the_evaluated_revision(self) -> None:
        """Before, during and after replacement: content, filters, ordering, counts, legacy records, findings."""

        from app.finding_service import evaluate_findings
        from app.vulnerability_service import evaluate_vulnerabilities

        a, b = self.LIFECYCLE_A, self.LIFECYCLE_B
        default_a, default_b = self.lifecycle_defaults()
        old = self.import_lifecycle_catalog(default_a, default_b)
        now = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=30)
        self.ingest_linux_packages("site-a", now, {self.FIXTURE_PACKAGE: "1.4.2"}, "lin-site-a-lc-0")
        # A second site whose findings are not evaluated yet (its ingestion's finding step is held back).
        with patch("app.main.evaluate_findings"):
            self.ingest_linux_packages("site-b", now, {self.FIXTURE_PACKAGE: "1.4.2"}, "lin-site-b-lc-0")
        admin = self.admin()
        _, rita = self.ready_operator(admin, "rita", site="site-a", role="responder")

        def records(page: dict[str, Any]) -> list[str]:
            return [item["source_record_id"] for item in page["items"]]

        before = self.vulnerability_page(rita)
        self.assertEqual(records(before), [b, a])
        self.assertEqual({item["advisory_evidence_state"] for item in before["items"]}, {"verified"})
        item_a = before["items"][1]
        self.assertEqual((item_a["severity"], item_a["cvss"], item_a["advisory_checksum"], item_a["fixed_version"]),
                         ("medium", 5.5, old[a], "3.0.0"))
        self.assertEqual(records(self.vulnerability_page(rita, "&severity=medium")), [a])
        committed = self.pair_state("site-a", a)
        self.assertEqual(committed["finding"][0]["severity"], "medium")

        # Replacement under the same source ID, before any reevaluation.
        replacement = self.lifecycle_advisory(
            a, severity="critical", cvss=9.9, known_exploited=True, fixed="2.9.9",
            title="Replacement lifecycle record (not a real vulnerability)", modified_at="2026-12-07T13:31:17Z")
        new = self.import_lifecycle_catalog(replacement, default_b)
        self.assertNotEqual(new[a], old[a])
        pending = self.vulnerability_page(rita)
        self.assertEqual(records(pending), [b, a])  # unverified rows rank last
        pending_a = pending["items"][1]
        self.assertEqual(pending_a["advisory_evidence_state"], "pending-reevaluation")
        self.assertEqual(pending_a["advisory_checksum"], old[a])
        for field in ("severity", "cvss", "known_exploited", "title", "summary", "modified_at", "affected_range",
                      "fixed_version"):
            self.assertIsNone(pending_a[field], field)
        self.assertEqual((pending_a["aliases"], pending_a["references"]), ([], []))
        self.assertEqual((pending_a["match_status"], pending_a["advisory_current"]), ("affected", True))
        self.assertEqual(pending["items"][0]["advisory_evidence_state"], "verified")
        routes = (pending, self.body(rita, "/vulnerabilities/assets/host-linux-a?site_id=site-a"),
                  self.body(rita, f"/vulnerabilities/advisories/{self.advisory_id(a)}"))
        serialized = json.dumps(routes)
        # Anchored on the serialized fields, so a generated timestamp (for example 03:42:39.95) never matches.
        for current in (new[a], "Replacement lifecycle record", '"2.9.9"', '"2026-12-07T13:31:17', '"cvss": 9.9'):
            self.assertNotIn(current, serialized, current)
        for query in ("&severity=critical", "&severity=medium", "&known_exploited=true"):
            self.assertEqual(records(self.vulnerability_page(rita, query)), [], query)
        self.assertEqual(records(self.vulnerability_page(rita, "&fixed_version_available=true")), [b])
        self.assertEqual(records(self.vulnerability_page(rita, "&fixed_version_available=false")), [])
        self.assertEqual(records(self.vulnerability_page(rita, "&severity=high")), [b])

        # Findings re-evaluated meanwhile keep their committed content and citations.
        evaluate_findings(trigger_type="manual", requested_by="unit-test", site_id="site-a")
        kept = self.pair_state("site-a", a)
        self.assertEqual(kept["finding"], committed["finding"])
        self.assertEqual(kept["evidence"], committed["evidence"])
        # Unverified evidence never opens a finding (no stale first insert); verified evidence does.
        evaluate_findings(trigger_type="manual", requested_by="unit-test", site_id="site-b")
        self.assertEqual(self.pair_state("site-b", a)["finding"], [])
        self.assertEqual(self.pair_state("site-b", b)["finding"][0]["severity"], "high")

        # A match without an evaluation record (recorded before revisions were) is unavailable.
        with self.database_engine.begin() as connection:
            connection.execute(text("DELETE FROM vulnerability_match_history WHERE match_id = :m"),
                               {"m": kept["match"]["match_id"]})
        legacy = self.vulnerability_page(rita)
        legacy_a = legacy["items"][1]
        self.assertEqual((records(legacy), legacy_a["advisory_evidence_state"], legacy_a["advisory_checksum"],
                          legacy_a["severity"]), ([b, a], "unavailable", None, None))

        # Reevaluation verifies the replacement everywhere.
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a")
        after = self.vulnerability_page(rita)
        self.assertEqual(records(after), [a, b])
        after_a = after["items"][0]
        self.assertEqual((after_a["advisory_evidence_state"], after_a["severity"], after_a["cvss"],
                          after_a["known_exploited"], after_a["advisory_checksum"], after_a["fixed_version"]),
                         ("verified", "critical", 9.9, True, new[a], "2.9.9"))
        self.assertEqual(records(self.vulnerability_page(rita, "&severity=critical")), [a])
        self.assertEqual(records(self.vulnerability_page(rita, "&known_exploited=true")), [a])
        self.assertEqual(self.pair_state("site-a", a)["finding"][0]["severity"], "critical")

    def test_the_store_and_the_shared_rule_agree_on_advisory_evidence_state(self) -> None:
        """The SQL state that filters and orders equals the shared Python rule on every record shape."""

        from app.critical_exposure import advisory_evidence_state
        from app.vulnerability_store import SqlVulnerabilityStore

        self.lifecycle_sites("site-a", advisories=(self.lifecycle_defaults()[0],))
        (match,) = self.rows("SELECT * FROM vulnerability_matches WHERE site_id = 'site-a'")
        (latest,) = self.rows("SELECT * FROM vulnerability_match_history WHERE match_id = :m "
                              "ORDER BY history_id DESC LIMIT 1", m=match["match_id"])
        identity = latest["snapshot_json"]["component_identity"]
        later = match["evaluated_at"] + timedelta(seconds=1)
        malformed = [None, [], {"mapping": "unmapped"}, {**identity, "ecosystem": 7},
                     {**identity, "mapping": {**identity["mapping"], "state": None, "reviewed_product": {"vendor": ""}}},
                     {**identity, "mapping": {**identity["mapping"], "candidate_products": [["a", "b", "c"]]}},
                     {**identity, "mapping": {**identity["mapping"], "candidate_products": "a"}},
                     {key: value for key, value in identity.items() if key != "mapping"},
                     # A reviewed product missing a required field: SQL must not read the absent
                     # key as unknown and so pass the record.
                     {**identity, "mapping": {**identity["mapping"],
                                              "reviewed_product": {"product": "p", "mapping_ref": "r"}}},
                     {**identity, "mapping": {**identity["mapping"],
                                              "reviewed_product": {"vendor": "v", "product": "p"}}},
                     # A reviewed product with an empty required field.
                     {**identity, "mapping": {**identity["mapping"], "reviewed_product":
                                              {"vendor": "", "product": "p", "mapping_ref": "r"}}},
                     {**identity, "mapping": {**identity["mapping"], "reviewed_product":
                                              {"vendor": "v", "product": "", "mapping_ref": "r"}}},
                     {**identity, "mapping": {**identity["mapping"], "reviewed_product":
                                              {"vendor": "v", "product": "p", "mapping_ref": ""}}},
                     # A JSON string holding an encoded basis is a string, not a basis.
                     json.dumps(identity)]
        cases: list[tuple[str, str, dict[str, Any], str]] = [
            ("as recorded", "", {}, "verified"),
            ("blank checksum", "UPDATE vulnerability_match_history SET current_advisory_checksum = '  ' "
                               "WHERE history_id = :h", {}, "unavailable"),
            ("no checksum", "UPDATE vulnerability_match_history SET current_advisory_checksum = NULL "
                            "WHERE history_id = :h", {}, "unavailable"),
            ("other status", "UPDATE vulnerability_match_history SET current_status = 'fixed' WHERE history_id = :h",
             {}, "unavailable"),
            ("other version", "UPDATE vulnerability_match_history SET current_version = '9' WHERE history_id = :h",
             {}, "unavailable"),
            ("both versions unknown", "UPDATE vulnerability_match_history SET current_version = NULL "
                                      "WHERE history_id = :h; UPDATE vulnerability_matches SET installed_version = "
                                      "NULL WHERE match_id = :m", {}, "verified"),
            ("recorded after the match", "UPDATE vulnerability_match_history SET evaluated_at = :t "
                                         "WHERE history_id = :h", {"t": later}, "unavailable"),
            ("withdrawn since", "UPDATE advisories SET current = FALSE WHERE advisory_id = :a", {},
             "pending-reevaluation"),
            ("withdrawn and evaluated so", "UPDATE advisories SET current = FALSE WHERE advisory_id = :a; "
                                           "UPDATE vulnerability_matches SET match_status = 'advisory-withdrawn' "
                                           "WHERE match_id = :m; UPDATE vulnerability_match_history SET "
                                           "current_status = 'advisory-withdrawn' WHERE history_id = :h", {},
             "verified"),
            ("replaced", "UPDATE advisories SET checksum = :c WHERE advisory_id = :a", {"c": "e" * 64},
             "pending-reevaluation"),
            ("no record", "DELETE FROM vulnerability_match_history WHERE match_id = :m", {}, "unavailable"),
        ] + [(f"checksum {label}", "UPDATE vulnerability_match_history SET current_advisory_checksum = :c "
                                   "WHERE history_id = :h", {"c": value}, "unavailable")
             # Only a lowercase SHA-256 hex digest names a revision; the SQL and
             # Python rules must not differ on what counts as blank.
             for label, value in (("control padded", "" * 64), ("not hex", "g" * 64),
                                  ("upper case", "B" * 64), ("short", "b" * 63), ("long", "b" * 65),
                                  ("padded", " " + "b" * 64))
        ] + [(f"identity {index}", "UPDATE vulnerability_match_history SET snapshot_json = jsonb_set(snapshot_json, "
                                   "'{component_identity}', CAST(:j AS JSONB)) WHERE history_id = :h",
              {"j": json.dumps(value)}, "unavailable") for index, value in enumerate(malformed)]

        class OneTransaction:
            """Every read of the store joins the case's transaction, which is rolled back afterwards."""

            def __init__(self, connection: Any) -> None:
                self.connection = connection

            @contextmanager
            def begin(self) -> Iterator[Any]:
                yield self.connection

            connect = begin

        store = SqlVulnerabilityStore()
        store.ensure_schema()
        for label, statements, extra, expected in cases:
            with self.subTest(label):
                connection = self.database_engine.connect()
                transaction = connection.begin()
                try:
                    for statement in filter(None, (part.strip() for part in statements.split(";"))):
                        connection.execute(text(statement), {"h": latest["history_id"], "m": match["match_id"],
                                                             "a": match["advisory_id"], **extra})
                    with patch("app.database.get_engine", return_value=OneTransaction(connection)),                             patch("app.schema_migrations.ensure_schema_ready"):
                        (item,) = store.list_matches(site_id="site-a", limit=10)["items"]
                    self.assertEqual((item["advisory_evidence_state"], advisory_evidence_state(item)),
                                     (expected, expected))
                finally:
                    transaction.rollback()
                    connection.close()


    # ------------------------------------------------- revision coherence

    KEV_RANSOMWARE = "CVE-2099-10001"
    KEV_LISTED = "CVE-2099-10002"
    KEV_V2_ONLY = "CVE-2099-10004"

    def kev_import(self, name: str, *, sequence: int) -> dict[str, Any]:
        """Activate one controlled KEV fixture catalog (not real data)."""

        from pathlib import Path

        from app.kev_catalog import canonical_kev_bytes, normalize_cisa_kev_catalog, parse_cisa_kev_bytes
        from app.kev_store import import_kev_catalog

        fixture = Path(__file__).resolve().parent / "fixtures" / "cisa-kev" / name
        catalog = normalize_cisa_kev_catalog(parse_cisa_kev_bytes(fixture.read_bytes()))
        with self.database_engine.begin() as connection:
            return import_kev_catalog(connection, catalog=catalog,
                                      checksum=hashlib.sha256(canonical_kev_bytes(catalog)).hexdigest(),
                                      imported_at=datetime.now(timezone.utc), catalog_sequence=sequence,
                                      source_digest=f"{sequence:064x}",
                                      provenance={"source": catalog.source.model_dump(mode="json")})

    def match_view(self, site: str, record_id: str) -> dict[str, Any]:
        from app.vulnerability_store import SqlVulnerabilityStore

        (item,) = SqlVulnerabilityStore().list_matches(site_id=site, advisory_id=self.advisory_id(record_id),
                                                       limit=10)["items"]
        return item

    def kev_view(self, site: str, record_id: str) -> tuple[str, list[str]]:
        item = self.match_view(site, record_id)
        return item["kev"]["status"], sorted(record["cve_id"] for record in item["kev"]["records"])

    def current_factors(self, site: str, record_id: str) -> list[tuple[str, str]]:
        return [(row["cve_id"], row["priority_status"]) for row in self.rows(
            "SELECT vpf.cve_id, vpf.priority_status FROM vulnerability_priority_factors vpf "
            "JOIN vulnerability_matches vm ON vm.match_id = vpf.match_id "
            "JOIN advisories a ON a.advisory_id = vm.advisory_id "
            "WHERE vm.site_id = :s AND a.source_record_id = :r AND vpf.current ORDER BY vpf.cve_id",
            s=site, r=record_id)]

    def kev_evidence_types(self, site: str, record_id: str) -> set[str]:
        return {row["evidence_type"] for row in self.pair_state(site, record_id)["evidence"]
                if row["evidence_type"].startswith("kev-")}

    def reevaluate(self, record_id: str, **options: Any) -> Any:
        from app.vulnerability_service import evaluate_vulnerabilities

        return evaluate_vulnerabilities(trigger_type="manual", advisory_id=self.advisory_id(record_id),
                                        raise_finding_errors=True, **options)

    def findings_snapshot(self, where: str = "TRUE", **params: Any) -> list[dict[str, Any]]:
        """Every column of the selected findings, with their citations, decisions and evidence history."""

        findings = self.rows(f"SELECT * FROM findings WHERE {where} ORDER BY finding_id", **params)
        ids = [row["finding_id"] for row in findings] or ["<none>"]
        return [findings,
                self.rows("SELECT * FROM finding_evidence WHERE finding_id = ANY(:ids) "
                          "ORDER BY finding_id, evidence_ref", ids=ids),
                self.rows("SELECT * FROM finding_decisions WHERE finding_id = ANY(:ids) ORDER BY finding_id",
                          ids=ids),
                self.rows("SELECT * FROM finding_resolution_evidence WHERE finding_id = ANY(:ids) "
                          "ORDER BY finding_id, evidence_ref", ids=ids)]

    def test_kev_evidence_follows_every_reevaluated_advisory_revision(self) -> None:
        """Alias switch, removal and addition, then KEV rotation: positives, weights and citations follow."""

        a = self.LIFECYCLE_A
        _, default_b = self.lifecycle_defaults()
        self.lifecycle_sites("site-a", "site-b",
                             advisories=(self.lifecycle_advisory(a, aliases=[self.KEV_RANSOMWARE]), default_b))
        self.kev_import("catalog-v1.json", sequence=1)
        self.reevaluate(a)
        sites = ("site-a", "site-b")
        for site in sites:
            self.assertEqual(self.kev_view(site, a), ("known_exploited_ransomware", [self.KEV_RANSOMWARE]))
            self.assertEqual(self.current_factors(site, a), [(self.KEV_RANSOMWARE, "known_exploited_ransomware")])
            self.assertEqual(self.kev_evidence_types(site, a), {"kev-prioritization-ransomware"})

        def revise(aliases: list[str], status: str, cves: list[str], factors: list[tuple[str, str]],
                   types: set[str]) -> None:
            self.import_lifecycle_catalog(self.lifecycle_advisory(a, aliases=aliases), default_b)
            # Until reevaluation nothing of either revision's exploitation is presented as current.
            pending = self.match_view("site-a", a)
            self.assertEqual((pending["advisory_evidence_state"], pending["kev"]["status"], pending["kev"]["records"]),
                             ("pending-reevaluation", "advisory-evidence-unverified", []))
            # The KEV reads (summary, records, factors) count no current KEV match from an unverified pair.
            from app.kev_store import SqlKevStore

            self.assertEqual(SqlKevStore().summary(site_id="site-a")["current"]["matches"], 0, aliases)
            self.reevaluate(a)
            for site in sites:
                self.assertEqual(self.kev_view(site, a), (status, cves), (aliases, site))
                self.assertEqual(self.current_factors(site, a), factors, (aliases, site))
                self.assertEqual(self.kev_evidence_types(site, a), types, (aliases, site))

        # Another listed CVE without ransomware evidence replaces the ransomware-linked one.
        revise([self.KEV_LISTED], "known_exploited", [self.KEV_LISTED], [(self.KEV_LISTED, "known_exploited")],
               {"kev-prioritization"})
        revise([], "alias missing", [], [], set())
        revise([self.KEV_V2_ONLY], "not_in_active_kev", [], [], set())
        # The KEV catalog rotates; the advisory does not change.
        rotation = self.kev_import("catalog-v2.json", sequence=2)
        self.assertTrue({"site-a", "site-b"} <= set(rotation["affected_site_ids"]), rotation)
        from app.finding_service import evaluate_findings

        for site in rotation["affected_site_ids"]:
            evaluate_findings(trigger_type="kev-catalog-activate", requested_by="unit-test", site_id=site,
                              rule_ids=("vulnerable-component",))
        for site in sites:
            self.assertEqual(self.kev_view(site, a), ("known_exploited", [self.KEV_V2_ONLY]))
            self.assertEqual(self.current_factors(site, a), [(self.KEV_V2_ONLY, "known_exploited")])
            self.assertEqual(self.kev_evidence_types(site, a), {"kev-prioritization"})
        # Every factor transition is audited, in order, for each site.
        history = [(row["cve_id"], row["previous_current"], row["current_current"]) for row in self.rows(
            "SELECT h.cve_id, h.previous_current, h.current_current FROM vulnerability_priority_factor_history h "
            "JOIN vulnerability_matches vm ON vm.match_id = h.match_id WHERE vm.site_id = 'site-a' "
            "AND vm.advisory_id = :a ORDER BY h.history_id", a=self.advisory_id(a))]
        self.assertEqual(history, [(self.KEV_RANSOMWARE, None, True), (self.KEV_RANSOMWARE, True, False),
                                   (self.KEV_LISTED, None, True), (self.KEV_LISTED, True, False),
                                   (self.KEV_V2_ONLY, None, True)])

    def test_without_a_kev_catalog_a_verified_revision_updates_its_finding_and_keeps_committed_kev(self) -> None:
        """Exploitation unknown (no active KEV catalog) withholds KEV only; advisory content still updates."""

        a = self.LIFECYCLE_A
        _, default_b = self.lifecycle_defaults()
        self.lifecycle_sites("site-a")
        self.reevaluate(a)
        self.assertEqual([f["severity"] for f in self.pair_state("site-a", a)["finding"]], ["medium"])
        # No KEV catalog was ever activated: a verified revision raises severity and changes the fix.
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, severity="critical", cvss=9.8, fixed="9.1.0"),
                                      default_b)
        self.reevaluate(a)
        (finding,) = self.pair_state("site-a", a)["finding"]
        self.assertEqual((finding["status"], finding["severity"]), ("active", "critical"))
        self.assertIn("9.1.0", finding["recommendation"])
        from app.finding_store import finding_id_for_dedupe
        from app.findings import _dedupe_key

        finding_id = finding_id_for_dedupe(_dedupe_key("vulnerable-component", "asset", "site-a",
                                                       self.match_view("site-a", a)["match_id"]))
        self.assertEqual(self.rows("SELECT evidence_state FROM findings WHERE finding_id = :f", f=finding_id),
                         [{"evidence_state": "exploitation-unavailable"}])
        # A committed KEV prioritization is kept, but never presented as current, when the catalog goes away.
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, severity="critical", cvss=9.8, fixed="9.1.0",
                                                              aliases=[self.KEV_LISTED]), default_b)
        self.kev_import("catalog-v1.json", sequence=1)
        self.reevaluate(a)
        committed = self.pair_state("site-a", a)
        self.assertEqual(self.kev_evidence_types("site-a", a), {"kev-prioritization"})
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE kev_catalog_imports SET active = FALSE"))
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, severity="high", cvss=8.0, fixed="9.2.0",
                                                              aliases=[self.KEV_LISTED]), default_b)
        self.reevaluate(a)
        kept = self.pair_state("site-a", a)
        self.assertEqual(kept["finding"][0]["severity"], "high")
        self.assertEqual((kept["finding"][0]["title"], kept["finding"][0]["recommendation"]),
                         (committed["finding"][0]["title"], committed["finding"][0]["recommendation"]))
        self.assertEqual(self.kev_evidence_types("site-a", a), {"kev-prioritization"})
        freshness = {row["evidence_type"]: row["freshness"] for row in self.rows(
            "SELECT evidence_type, freshness FROM finding_evidence WHERE finding_id = :f", f=finding_id)}
        self.assertEqual(freshness["kev-prioritization"], "unknown")
        # Resolved, then affected again while exploitation is still unknown: the new episode carries no KEV
        # citation, title or recommendation from the previous one.
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, severity="high", cvss=8.0, fixed="1.2.0",
                                                              aliases=[self.KEV_LISTED]), default_b)
        self.reevaluate(a)
        self.assertEqual([f["status"] for f in self.pair_state("site-a", a)["finding"]], ["resolved"])
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, severity="high", cvss=8.0, fixed="9.3.0",
                                                              aliases=[self.KEV_LISTED]), default_b)
        self.reevaluate(a)
        (reopened,) = self.pair_state("site-a", a)["finding"]
        self.assertEqual((reopened["status"], reopened["reopen_count"]), ("active", 1))
        self.assertNotIn("KEV", reopened["title"])
        self.assertIn("9.3.0", reopened["recommendation"])
        self.assertEqual(self.kev_evidence_types("site-a", a), set())

    def test_a_kev_rotation_during_an_advisory_reevaluation_leaves_coherent_exploitation_evidence(self) -> None:
        """Two connections: the KEV catalog rotates after the advisory run read its inputs and before it writes."""

        from app import vulnerability_store
        from app.finding_service import evaluate_findings

        a = self.LIFECYCLE_A
        _, default_b = self.lifecycle_defaults()
        self.lifecycle_sites("site-a", "site-b",
                             advisories=(self.lifecycle_advisory(a, aliases=[self.KEV_LISTED]), default_b))
        self.kev_import("catalog-v1.json", sequence=1)
        self.reevaluate(a)
        self.assertEqual(self.kev_view("site-a", a), ("known_exploited", [self.KEV_LISTED]))
        # The replacement declares a CVE only the next KEV catalog lists.
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, aliases=[self.KEV_V2_ONLY]), default_b)
        read_done, rotation_done = threading.Event(), threading.Event()
        original = vulnerability_store.SqlVulnerabilityStore.components_for_matching
        errors: list[BaseException] = []

        def paused(store: Any, **kwargs: Any) -> Any:
            rows = original(store, **kwargs)
            read_done.set()
            rotation_done.wait(60)
            return rows

        def run() -> None:
            try:
                self.reevaluate(a)
            except BaseException as exc:  # noqa: BLE001 - reported below
                errors.append(exc)

        with patch.object(vulnerability_store.SqlVulnerabilityStore, "components_for_matching", paused):
            worker = threading.Thread(target=run)
            worker.start()
            self.assertTrue(read_done.wait(60))
        rotation = self.kev_import("catalog-v2.json", sequence=2)
        for site in rotation["affected_site_ids"]:
            evaluate_findings(trigger_type="kev-catalog-activate", requested_by="unit-test", site_id=site,
                              rule_ids=("vulnerable-component",))
        rotation_done.set()
        worker.join(60)
        self.assertEqual(errors, [])
        # Whatever the interleaving, every surface follows the current advisory revision and KEV catalog.
        for site in ("site-a", "site-b"):
            self.assertEqual(self.kev_view(site, a), ("known_exploited", [self.KEV_V2_ONLY]), site)
            self.assertEqual(self.current_factors(site, a), [(self.KEV_V2_ONLY, "known_exploited")], site)
            self.assertEqual(self.kev_evidence_types(site, a), {"kev-prioritization"}, site)
            citations = json.dumps(self.findings_snapshot("site_id = :s", s=site), default=str)
            self.assertNotIn(self.KEV_LISTED, citations, site)

    def test_a_rolled_back_kev_catalog_and_its_unavailability_are_never_current_positives(self) -> None:
        a = self.LIFECYCLE_A
        _, default_b = self.lifecycle_defaults()
        self.lifecycle_sites("site-a", advisories=(self.lifecycle_advisory(a, aliases=[self.KEV_LISTED]), default_b))
        self.kev_import("catalog-v1.json", sequence=1)
        self.reevaluate(a)
        self.assertEqual(self.kev_view("site-a", a), ("known_exploited", [self.KEV_LISTED]))
        # v2 no longer lists the CVE; rolling back to v1 lists it again.
        self.kev_import("catalog-v2.json", sequence=2)
        self.assertEqual(self.kev_view("site-a", a), ("not_in_active_kev", []))
        self.assertEqual(self.current_factors("site-a", a), [])
        self.kev_import("catalog-v1.json", sequence=3)
        self.assertEqual(self.kev_view("site-a", a), ("known_exploited", [self.KEV_LISTED]))
        # No active catalog: exploitation is unknown, never a clean negative.
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE kev_catalog_imports SET active = FALSE"))
        self.assertEqual(self.kev_view("site-a", a), ("KEV data unavailable", []))
        from app.kev_store import SqlKevStore

        summary = SqlKevStore().summary(site_id="site-a")
        self.assertEqual((summary["freshness"], summary["current"]), ("unavailable", None))

    def test_every_activation_is_a_distinct_revision_identity(self) -> None:
        """A run that read the advisory before its omission decides nothing, and a later activation verifies."""

        from app.advisory_store import SqlAdvisoryStore
        from app.vulnerability_service import evaluate_vulnerabilities

        a = self.LIFECYCLE_A
        _, default_b = self.lifecycle_defaults()
        original = self.lifecycle_advisory(a)
        self.lifecycle_sites("site-a", advisories=(original, default_b))
        self.reevaluate(a)
        advisory_id = self.advisory_id(a)
        self.assertEqual(self.match_view("site-a", a)["advisory_evidence_state"], "verified")
        # A run reads A while it is current; the catalog then omits A before the run's result is applied.
        current_rows = SqlAdvisoryStore().list_advisories_for_matching(
            advisory_ids=[advisory_id], revision_heads_for=[advisory_id], limit=1_000)
        self.import_lifecycle_catalog(default_b)
        before = self.pair_state("site-a", a)
        evaluate_vulnerabilities(trigger_type="manual", advisory_rows=current_rows,
                                 reconcile_advisory_ids=[advisory_id], raise_finding_errors=True)
        self.assertEqual((self.pair_state("site-a", a)["match"], self.pair_state("site-a", a)["history"]),
                         (before["match"], before["history"]))
        self.assertEqual(self.match_view("site-a", a)["advisory_evidence_state"], "pending-reevaluation")
        # The omission is decided (withdrawn); the delayed run's affected result still never replaces it.
        self.reevaluate(a)
        self.assertEqual(self.match_view("site-a", a)["match_status"], "advisory-withdrawn")
        before = self.pair_state("site-a", a)
        evaluate_vulnerabilities(trigger_type="manual", advisory_rows=current_rows,
                                 reconcile_advisory_ids=[advisory_id], raise_finding_errors=True)
        self.assertEqual((self.pair_state("site-a", a)["match"], self.pair_state("site-a", a)["history"]),
                         (before["match"], before["history"]))
        withdrawn = self.match_view("site-a", a)
        self.assertEqual((withdrawn["match_status"], withdrawn["advisory_evidence_state"]),
                         ("advisory-withdrawn", "verified"))

    def test_identical_content_activated_again_without_an_evaluation_verifies_only_once_reevaluated(self) -> None:
        """The same outcome, decided against a new activation, is recorded so the pair verifies again."""

        a = self.LIFECYCLE_A
        _, default_b = self.lifecycle_defaults()
        original = self.lifecycle_advisory(a)
        self.lifecycle_sites("site-a", advisories=(original, default_b))
        self.reevaluate(a)
        self.assertEqual(self.match_view("site-a", a)["advisory_evidence_state"], "verified")
        # Omitted and activated again with no evaluation in between: the stored outcome is unchanged.
        self.import_lifecycle_catalog(default_b)
        self.import_lifecycle_catalog(original, default_b)
        self.assertEqual(self.match_view("site-a", a)["advisory_evidence_state"], "pending-reevaluation")
        history = self.pair_state("site-a", a)["history"]
        self.reevaluate(a)
        verified = self.match_view("site-a", a)
        self.assertEqual((verified["match_status"], verified["advisory_evidence_state"]), ("affected", "verified"))
        latest = self.pair_state("site-a", a)["history"]
        self.assertEqual(len(latest), len(history) + 1)
        self.assertEqual((latest[-1]["previous_status"], latest[-1]["current_status"]), ("affected", "affected"))

    def test_omitting_a_withdrawn_advisory_is_a_new_activation_its_pair_must_be_decided_against(self) -> None:
        """A withdrawal decided on the published revision does not verify the later omission of that advisory."""

        a = self.LIFECYCLE_A
        _, default_b = self.lifecycle_defaults()
        withdrawn = {**self.lifecycle_advisory(a), "withdrawn_at": "2026-11-20T00:00:00Z"}
        self.lifecycle_sites("site-a", advisories=(withdrawn, default_b))
        self.reevaluate(a)
        decided = self.match_view("site-a", a)
        self.assertEqual((decided["match_status"], decided["advisory_evidence_state"]),
                         ("advisory-withdrawn", "verified"))
        (published,) = self.rows("SELECT activation FROM advisories WHERE source_record_id = :r", r=a)
        self.assertEqual(self.pair_state("site-a", a)["history"][-1]["current_advisory_activation"],
                         published["activation"])
        # The catalog then omits it: a different activation from the one the withdrawal was decided against.
        self.import_lifecycle_catalog(default_b)
        self.assertEqual(self.match_view("site-a", a)["advisory_evidence_state"], "pending-reevaluation")
        (omitted,) = self.rows("SELECT current, activation FROM advisories WHERE source_record_id = :r", r=a)
        self.assertEqual((omitted["current"], omitted["activation"]), (False, published["activation"] + 1))
        history = self.pair_state("site-a", a)["history"]
        self.reevaluate(a)
        reverified = self.match_view("site-a", a)
        self.assertEqual((reverified["match_status"], reverified["advisory_evidence_state"]),
                         ("advisory-withdrawn", "verified"))
        latest = self.pair_state("site-a", a)["history"]
        self.assertEqual(len(latest), len(history) + 1)
        self.assertEqual((latest[-1]["previous_status"], latest[-1]["current_status"],
                          latest[-1]["current_advisory_activation"]),
                         ("advisory-withdrawn", "advisory-withdrawn", omitted["activation"]))

    def test_a_withdrawal_takes_precedence_over_a_confirmed_removal(self) -> None:
        """A withdrawn advisory's pair stays withdrawn when its component was also removed: never not-affected."""

        from app.vulnerability_service import evaluate_vulnerabilities
        from app.vulnerability_store import SqlVulnerabilityStore

        a = self.LIFECYCLE_A
        default_a, default_b = self.lifecycle_defaults()
        self.import_lifecycle_catalog(default_a, default_b)
        # Another, unaffected package stays installed, so the run reads the advisories.
        self.ingest_linux_packages("site-a", datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=30),
                                   {self.FIXTURE_PACKAGE: "1.4.2", "oaw-unrelated-tool": "1.0.0"}, "lin-site-a-lc-wr")
        before = self.pair_state("site-a", a)
        self.assertEqual(before["match"]["match_status"], "affected")
        # A complete inventory removed the component: removal is established on its own.
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE asset_components SET active = FALSE WHERE component_id = :c"),
                               {"c": before["match"]["component_id"]})
            connection.execute(text("UPDATE component_source_presence SET active = FALSE, not_observed_at = NOW() "
                                    "WHERE component_id = :c"), {"c": before["match"]["component_id"]})
        original_reconcile = SqlVulnerabilityStore.reconcile
        omitted: list[dict[str, str]] = []

        def omitting(store: Any, **kwargs: Any) -> int:
            # The run read A while it was current; the catalog withdraws A before the run reconciles.
            omitted.append(self.import_lifecycle_catalog(default_b))
            return original_reconcile(store, **kwargs)

        with patch.object(SqlVulnerabilityStore, "reconcile", omitting):
            evaluate_vulnerabilities(trigger_type="manual", site_id="site-a", update_findings=False)
        self.assertEqual(len(omitted), 1)
        self.assertNotIn(a, omitted[0])

        def assert_withdrawn() -> list[dict[str, Any]]:
            state = self.pair_state("site-a", a)
            view = self.match_view("site-a", a)
            self.assertEqual((view["match_status"], view["reason_codes"], view["advisory_evidence_state"]),
                             ("advisory-withdrawn", ["advisory-withdrawn-or-superseded"], "verified"))
            # Every decision since the removal names the withdrawal; none relabels the pair as not affected.
            later = state["history"][len(before["history"]):]
            self.assertTrue(later)
            self.assertEqual({row["current_status"] for row in later}, {"advisory-withdrawn"})
            return state["history"]

        decided = assert_withdrawn()
        # A later run of the site, with the advisory still withdrawn and the component still removed, keeps it.
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a", update_findings=False)
        self.assertEqual(assert_withdrawn(), decided)

    def test_unverified_evidence_never_lifts_an_expired_suppression(self) -> None:
        from app.finding_service import evaluate_findings

        a = self.LIFECYCLE_A
        _, default_b = self.lifecycle_defaults()
        self.lifecycle_sites("site-a")
        from app.finding_store import finding_id_for_dedupe
        from app.findings import _dedupe_key

        self.assertEqual([f["status"] for f in self.pair_state("site-a", a)["finding"]], ["active"])
        finding_id = finding_id_for_dedupe(_dedupe_key("vulnerable-component", "asset", "site-a",
                                                       self.pair_state("site-a", a)["match"]["match_id"]))
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE findings SET status = 'suppressed', suppressed_until = NOW() - "
                                    "INTERVAL '1 hour', suppression_reason = 'test' WHERE finding_id = :f"),
                               {"f": finding_id})
        # A replacement revision leaves the pair pending: the expired suppression is not lifted on that evidence.
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, severity="critical", cvss=9.4), default_b)
        evaluate_findings(trigger_type="manual", requested_by="unit-test", site_id="site-a")
        self.assertEqual([f["status"] for f in self.pair_state("site-a", a)["finding"]], ["suppressed"])
        # Once the revision is verified, the expired suppression ends as usual.
        self.reevaluate(a)
        self.assertEqual([f["status"] for f in self.pair_state("site-a", a)["finding"]], ["active"])

    def test_reactivated_identical_advisory_content_is_pending_until_reevaluated(self) -> None:
        """Omission, a withdrawal, then identical content again: no obsolete outcome reads or writes as verified."""

        from app.advisory_store import SqlAdvisoryStore
        from app.vulnerability_service import evaluate_vulnerabilities

        a = self.LIFECYCLE_A
        _, default_b = self.lifecycle_defaults()
        original = self.lifecycle_advisory(a, aliases=[self.KEV_RANSOMWARE])
        self.lifecycle_sites("site-a", advisories=(original, default_b))
        self.kev_import("catalog-v1.json", sequence=1)
        self.reevaluate(a)
        advisory_id = self.advisory_id(a)
        # The catalog omits A. A run reads A while it is omitted, and its result is delayed.
        self.import_lifecycle_catalog(default_b)
        omitted_rows = SqlAdvisoryStore().list_advisories_for_matching(
            advisory_ids=[advisory_id], revision_heads_for=[advisory_id], limit=1_000)
        self.reevaluate(a)
        withdrawn = self.match_view("site-a", a)
        self.assertEqual((withdrawn["match_status"], withdrawn["advisory_evidence_state"]),
                         ("advisory-withdrawn", "verified"))
        # Identical content is activated again: the withdrawal is no longer current evidence.
        self.import_lifecycle_catalog(original, default_b)
        restored = self.match_view("site-a", a)
        self.assertEqual((restored["match_status"], restored["advisory_evidence_state"], restored["kev"]["records"]),
                         ("advisory-withdrawn", "pending-reevaluation", []))
        before = self.pair_state("site-a", a)
        evaluate_vulnerabilities(trigger_type="manual", advisory_rows=omitted_rows,
                                 reconcile_advisory_ids=[advisory_id], raise_finding_errors=True)
        after = self.pair_state("site-a", a)
        self.assertEqual((after["match"], after["history"]), (before["match"], before["history"]))
        self.assertEqual(self.match_view("site-a", a)["advisory_evidence_state"], "pending-reevaluation")
        # Reevaluating the reactivated revision restores the verified outcome and its exploitation evidence.
        self.reevaluate(a)
        current = self.match_view("site-a", a)
        self.assertEqual((current["match_status"], current["advisory_evidence_state"]), ("affected", "verified"))
        self.assertEqual(self.kev_view("site-a", a), ("known_exploited_ransomware", [self.KEV_RANSOMWARE]))
        self.assertEqual([f["status"] for f in self.pair_state("site-a", a)["finding"]], ["active"])

    def test_unverified_evidence_never_resolves_opens_or_reopens_a_finding(self) -> None:
        from app.finding_service import evaluate_findings

        a = self.LIFECYCLE_A
        _, default_b = self.lifecycle_defaults()
        self.lifecycle_sites("site-a")
        # The fixed outcome is applied, but the finding evaluation after it did not run.
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, severity="medium", cvss=5.5, fixed="1.2.0"), default_b)
        self.reevaluate(a, update_findings=False)
        self.assertEqual(self.match_view("site-a", a)["match_status"], "fixed")
        self.assertEqual([f["status"] for f in self.pair_state("site-a", a)["finding"]], ["active"])
        # The advisory is replaced again before the finding is evaluated: the fixed outcome is pending.
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, severity="medium", cvss=5.5, fixed="1.2.0",
                                                              title="Replacement record (not a real vulnerability)"),
                                      default_b)
        self.assertEqual(self.match_view("site-a", a)["advisory_evidence_state"], "pending-reevaluation")
        evaluate_findings(trigger_type="manual", requested_by="unit-test", site_id="site-a")
        self.assertEqual([f["status"] for f in self.pair_state("site-a", a)["finding"]], ["active"])
        # Verified evidence of the current revision resolves it.
        self.reevaluate(a)
        resolved = self.pair_state("site-a", a)["finding"]
        self.assertEqual([f["status"] for f in resolved], ["resolved"])
        # An affected outcome that is pending reopens nothing and keeps the first resolution.
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, severity="medium", cvss=5.5), default_b)
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE vulnerability_matches SET match_status = 'affected' "
                                    "WHERE advisory_id = :a"), {"a": self.advisory_id(a)})
        evaluate_findings(trigger_type="manual", requested_by="unit-test", site_id="site-a")
        self.assertEqual(self.pair_state("site-a", a)["finding"], resolved)
        # An unverified affected outcome without a committed finding opens none.
        from app.database import list_control_tower_assets, list_sites
        from app.finding_store import finding_id_for_dedupe
        from app.findings import _dedupe_key

        pending = dict(self.match_view("site-a", a), match_id="vmt_" + "9" * 32)
        self.assertNotEqual(pending["advisory_evidence_state"], "verified")
        assets = list_control_tower_assets(limit=100, site_id="site-a")
        for asset in assets:
            asset["vulnerability_matches"] = [pending] if asset["asset_id"] == pending["asset_id"] else []
        evaluate_findings(trigger_type="manual", requested_by="unit-test", site_id="site-a",
                          rule_ids=("vulnerable-component",), sites=list_sites(limit=10, site_id="site-a"),
                          sensors=[], assets=assets)
        fabricated = finding_id_for_dedupe(_dedupe_key("vulnerable-component", "asset", "site-a",
                                                       pending["match_id"]))
        self.assertEqual(self.rows("SELECT finding_id FROM findings WHERE finding_id = :f", f=fabricated), [])
        self.assertEqual(self.pair_state("site-a", a)["finding"], resolved)

    def test_a_full_rebuild_reconciles_pairs_its_advisories_no_longer_enumerate(self) -> None:
        from app.vulnerability_service import evaluate_vulnerabilities

        a = self.LIFECYCLE_A
        _, default_b = self.lifecycle_defaults()
        self.lifecycle_sites("site-a", "site-b")
        checksums = self.import_lifecycle_catalog(
            self.lifecycle_advisory(a, severity="medium", cvss=5.5, name="oaw-other-lib"), default_b)
        try:
            rebuild = evaluate_vulnerabilities(trigger_type="manual", raise_finding_errors=True)
        except Exception as exc:  # noqa: BLE001 - a full rebuild must reconcile, not refuse.
            self.fail(f"the full rebuild did not reconcile: {exc!r}")
        self.assertEqual(self.rows("SELECT status FROM vulnerability_evaluation_runs WHERE run_id = :r",
                                   r=rebuild.run_id), [{"status": "completed"}])
        for site in ("site-a", "site-b"):
            state = self.pair_state(site, a)
            self.assertEqual((state["match"]["match_status"], state["history"][-1]["current_advisory_checksum"]),
                             ("not-affected", checksums[a]), site)
            self.assertEqual(self.match_view(site, a)["advisory_evidence_state"], "verified")
            self.assertEqual([f["status"] for f in state["finding"]], ["resolved"])

    def test_targeted_runs_change_only_the_findings_of_the_pairs_they_decide(self) -> None:
        a, b = self.LIFECYCLE_A, self.LIFECYCLE_B
        _, default_b = self.lifecycle_defaults()
        self.lifecycle_sites("site-a", "site-b")
        advisory_a, advisory_b = self.advisory_id(a), self.advisory_id(b)

        def outside(advisory_ids: list[str], sites: list[str]) -> list[Any]:
            """Every finding except those of the pairs the run decides."""

            from app.finding_store import finding_id_for_dedupe
            from app.findings import _dedupe_key

            decided = [finding_id_for_dedupe(_dedupe_key("vulnerable-component", "asset", row["site_id"],
                                                         row["match_id"]))
                       for row in self.rows("SELECT site_id, match_id FROM vulnerability_matches "
                                            "WHERE advisory_id = ANY(:a) AND site_id = ANY(:s)",
                                            a=advisory_ids, s=sites)]
            return self.findings_snapshot("NOT (finding_id = ANY(:x))", x=decided or ["<none>"])

        # Advisory-only: A becomes fixed on both sites; nothing else moves.
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, severity="medium", cvss=5.5, fixed="1.2.0"), default_b)
        before = outside([advisory_a], ["site-a", "site-b"])
        self.reevaluate(a)
        self.assertEqual(outside([advisory_a], ["site-a", "site-b"]), before)
        for site in ("site-a", "site-b"):
            self.assertEqual([f["status"] for f in self.pair_state(site, a)["finding"]], ["resolved"])
        # Component-only on site-a: A is affected again there; site-b and B stay byte for byte.
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, severity="medium", cvss=5.5), default_b)
        (component,) = self.rows("SELECT component_id FROM asset_components WHERE site_id = 'site-a'")
        before = outside([advisory_a, advisory_b], ["site-a"])
        from app.vulnerability_service import evaluate_vulnerabilities

        evaluate_vulnerabilities(trigger_type="manual", component_id=component["component_id"],
                                 raise_finding_errors=True)
        self.assertEqual(outside([advisory_a, advisory_b], ["site-a"]), before)
        self.assertEqual([f["status"] for f in self.pair_state("site-a", a)["finding"]], ["active"])
        self.assertEqual([f["status"] for f in self.pair_state("site-b", a)["finding"]], ["resolved"])
        # A is fixed on site-a but its finding evaluation was deferred, so A's verified fixed pair is eligible to
        # resolve while its finding is still active. A run targeted at B decides only B's pairs: it never resolves
        # A's finding, which belongs to a pair it did not decide.
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, severity="medium", cvss=5.5, fixed="1.2.0"), default_b)
        evaluate_vulnerabilities(trigger_type="manual", advisory_id=advisory_a, update_findings=False)
        self.assertEqual(self.match_view("site-a", a)["match_status"], "fixed")
        before = outside([advisory_b], ["site-a", "site-b"])
        self.assertEqual([f["status"] for f in self.pair_state("site-a", a)["finding"]], ["active"])
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, severity="medium", cvss=5.5, fixed="1.2.0"),
                                      self.lifecycle_advisory(b, severity="low", cvss=3.1))
        evaluate_vulnerabilities(trigger_type="manual", advisory_id=advisory_b, raise_finding_errors=True)
        self.assertEqual(outside([advisory_b], ["site-a", "site-b"]), before)
        self.assertEqual([f["status"] for f in self.pair_state("site-a", a)["finding"]], ["active"])

    def obligation_units(self, run_id: str) -> list[dict[str, Any]]:
        """The finding obligation units a vulnerability run owes, one per site."""

        return self.rows("SELECT site_id, state, attempts, manual_attempts, failure_class, settled_by "
                         "FROM finding_obligations WHERE run_id = :r ORDER BY site_id", r=run_id)

    def make_due(self, run_id: str) -> None:
        """Let the retry interval (or an owner's lease) pass for a run's units, without waiting."""

        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE finding_obligations SET next_due_at = NOW() - INTERVAL '1 second' "
                                    "WHERE run_id = :r"), {"r": run_id})

    def test_finding_obligation_retries_are_bounded_and_abandoned_owned_work_is_recovered(self) -> None:
        from app import vulnerability_service
        from app.finding_obligations import MAX_AUTOMATIC_ATTEMPTS, SqlFindingObligationStore
        from app.vulnerability_store import SqlVulnerabilityStore

        a = self.LIFECYCLE_A
        _, default_b = self.lifecycle_defaults()
        self.lifecycle_sites("site-a")
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, severity="medium", cvss=5.5, fixed="1.2.0"), default_b)
        store = SqlVulnerabilityStore()
        obligations = SqlFindingObligationStore()

        def unit(run_id: str) -> tuple[str, int]:
            (row,) = self.obligation_units(run_id)
            return row["state"], row["attempts"]

        with patch("app.finding_service.evaluate_findings", side_effect=RuntimeError("permanent failure")):
            failing = vulnerability_service.evaluate_vulnerabilities(trigger_type="manual",
                                                                    advisory_id=self.advisory_id(a))
            self.assertEqual(unit(failing.run_id), ("failed", 1))
            # A retry waits for its backoff: a unit just tried is not claimed again.
            self.assertEqual(obligations.claim_due(), [])
            # An owner's failure record releases only work never started; this one charges nothing more.
            vulnerability_service.record_finding_obligations([failing.run_id], status="failed",
                                                             error_code="RuntimeError")
            self.assertEqual(unit(failing.run_id), ("failed", 1))
            for attempt in range(2, MAX_AUTOMATIC_ATTEMPTS):
                self.make_due(failing.run_id)
                self.assertEqual(len(vulnerability_service.recover_finding_obligations(
                    requested_by="unit-test")["failed"]), 1)
                self.assertEqual(unit(failing.run_id), ("failed", attempt))
            # The last attempt exhausts it, loudly; it is never retried automatically again.
            self.make_due(failing.run_id)
            with self.assertLogs("app.finding_obligations", level="ERROR") as logged:
                vulnerability_service.recover_finding_obligations(requested_by="unit-test")
            self.assertIn("site-a", " ".join(logged.output))
            self.make_due(failing.run_id)
            self.assertEqual(obligations.claim_due(), [])
        self.assertEqual(unit(failing.run_id), ("exhausted", MAX_AUTOMATIC_ATTEMPTS))
        self.assertEqual(store.finding_obligation_counts()["exhausted"], 1)
        # Work a caller owned (deferred) and never finished is recovered once its lease has passed.
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, severity="high", cvss=7.5), default_b)
        owned = vulnerability_service.evaluate_vulnerabilities(trigger_type="manual", advisory_id=self.advisory_id(a),
                                                               update_findings=False)
        self.assertEqual(unit(owned.run_id), ("pending", 0))
        self.assertEqual(obligations.claim_due(), [])
        self.make_due(owned.run_id)
        recovered = vulnerability_service.recover_finding_obligations(requested_by="unit-test")
        self.assertEqual(len(recovered["settled"]), 1)
        self.assertEqual(unit(owned.run_id), ("completed", 1))
        self.assertEqual([f["status"] for f in self.pair_state("site-a", a)["finding"]], ["active"])
        # The owner's late failure record changes nothing it no longer owns.
        vulnerability_service.record_finding_obligations([owned.run_id], status="failed", error_code="Late")
        self.assertEqual(unit(owned.run_id), ("completed", 1))
        # The exhausted unit's pair was evaluated by that recovery (it saw the unit), so it is settled too:
        # superseded, keeping its exhaustion history.
        (exhausted,) = self.rows("SELECT state, settled_by, attempts, exhausted_at IS NOT NULL AS was_exhausted, "
                                 "recovered_at IS NOT NULL AS recovered FROM finding_obligations WHERE run_id = :r",
                                 r=failing.run_id)
        self.assertEqual(exhausted, {"state": "superseded", "settled_by": "superseding",
                                     "attempts": MAX_AUTOMATIC_ATTEMPTS, "was_exhausted": True, "recovered": True})

    def test_a_finding_failure_after_applied_matches_is_a_durable_recoverable_obligation(self) -> None:
        from app import vulnerability_service

        a = self.LIFECYCLE_A
        _, default_b = self.lifecycle_defaults()
        self.lifecycle_sites("site-a")
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, severity="medium", cvss=5.5, fixed="1.2.0"), default_b)
        with patch("app.finding_service.evaluate_findings", side_effect=RuntimeError("injected failure")):
            result = vulnerability_service.evaluate_vulnerabilities(trigger_type="manual",
                                                                   advisory_id=self.advisory_id(a))
        self.assertEqual(self.rows("SELECT status FROM vulnerability_evaluation_runs WHERE run_id = :r",
                                   r=result.run_id), [{"status": "completed"}])
        (owed,) = self.obligation_units(result.run_id)
        self.assertEqual((owed["state"], owed["failure_class"], owed["attempts"]), ("failed", "RuntimeError", 1))
        self.assertEqual(self.match_view("site-a", a)["match_status"], "fixed")
        self.assertEqual([f["status"] for f in self.pair_state("site-a", a)["finding"]], ["active"])
        self.make_due(result.run_id)
        recovered = vulnerability_service.recover_finding_obligations(requested_by="unit-test")
        self.assertEqual(len(recovered["settled"]), 1)
        (settled,) = self.obligation_units(result.run_id)
        self.assertEqual((settled["state"], settled["settled_by"], settled["attempts"]),
                         ("completed", "own-attempt", 2))
        resolved = self.pair_state("site-a", a)["finding"]
        self.assertEqual([f["status"] for f in resolved], ["resolved"])
        # Recovery is exactly once.
        self.make_due(result.run_id)
        self.assertEqual(vulnerability_service.recover_finding_obligations(requested_by="unit-test")["settled"], [])
        self.assertEqual(self.pair_state("site-a", a)["finding"], resolved)

    def test_ingestion_records_its_finding_obligations_and_a_failed_one_is_recovered(self) -> None:
        """The ingestion owns its runs' finding evaluation; a failure is released to recovery, uncharged,
        and the next ingestion's evaluation of the asset covers it."""

        a = self.LIFECYCLE_A
        self.import_lifecycle_catalog(self.lifecycle_advisory(a))
        earlier = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=40)

        def inventory_units() -> list[dict[str, Any]]:
            return self.rows("SELECT o.state, o.attempts, o.failure_class, o.settled_by "
                             "FROM finding_obligations o JOIN vulnerability_evaluation_runs r ON r.run_id = o.run_id "
                             "WHERE r.trigger_type = 'canonical-inventory' ORDER BY r.started_at, r.run_id")

        with patch("app.main.evaluate_findings", side_effect=RuntimeError("injected finding failure")):
            self.ingest_linux_packages("site-a", earlier, {self.FIXTURE_PACKAGE: "1.4.2"}, "lin-site-a-ob-0")
        (failed,) = inventory_units()
        # The run applied its pair; the evaluation it owed is released to recovery, due now and uncharged.
        self.assertEqual(failed, {"state": "pending", "attempts": 0, "failure_class": "RuntimeError",
                                  "settled_by": None})
        self.assertEqual(self.match_view("site-a", a)["match_status"], "affected")
        self.ingest_linux_packages("site-a", earlier + timedelta(minutes=10), {self.FIXTURE_PACKAGE: "1.4.2"},
                                   "lin-site-a-ob-1")
        # The second ingestion's evaluation of the asset saw both units and covered both pairs.
        self.assertEqual(inventory_units(), [
            {"state": "superseded", "attempts": 0, "failure_class": "RuntimeError", "settled_by": "superseding"},
            {"state": "superseded", "attempts": 0, "failure_class": None, "settled_by": "superseding"},
        ])
        self.assertEqual([f["status"] for f in self.pair_state("site-a", a)["finding"]], ["active"])

    def test_a_removed_component_is_not_affected_even_when_its_pair_came_from_a_reviewed_mapping(self) -> None:
        """Removal by a complete inventory is affirmative evidence; a reviewed identity only loses identity."""

        from app import main
        from app.canonical_ingestion import endpoint_envelope, ingest
        from app.endpoint_agent_contracts import EndpointInventoryRequest
        from app.endpoint_agent_identity import authenticate_agent_request
        from app.vulnerability_store import SqlVulnerabilityStore

        now = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=5)
        self.reviewed_git_site(now, {"host-win-a": (self.GIT_PUBLISHER, "2.49.0")})

        def git_match() -> dict[str, Any]:
            return {item["asset_id"]: item
                    for item in SqlVulnerabilityStore().list_matches(site_id="site-a", limit=200)["items"]}["host-win-a"]

        self.assertEqual(git_match()["match_status"], "affected")
        self.assertTrue(git_match()["matched_identifier"].startswith("reviewed-product:"))
        from app.finding_service import evaluate_findings
        from app.finding_store import finding_id_for_dedupe
        from app.findings import _dedupe_key

        evaluate_findings(trigger_type="test", requested_by="unit-test", site_id="site-a",
                          rule_ids=("vulnerable-component",))
        finding_id = finding_id_for_dedupe(_dedupe_key("vulnerable-component", "asset", "site-a",
                                                       git_match()["match_id"]))

        def finding() -> list[dict[str, Any]]:
            return self.rows("SELECT status, evidence_state FROM findings WHERE finding_id = :f", f=finding_id)

        self.assertEqual([row["status"] for row in finding()], ["active"])
        # A later complete inventory of the same source no longer reports Git.
        later = now + timedelta(minutes=1)
        # From the same source that reported it: only that source's complete inventory removes it.
        context = self.windows_agent_context
        payload = EndpointInventoryRequest.model_validate({
            "schema_version": "oaw.endpoint-inventory.v1", "inventory_batch_id": "win-site-a-removed",
            "observed_at": later.isoformat(), "inventory_mode": "complete", "agent_version": "0.1.0",
            "platform": "windows", "architecture": "amd64",
            "software_sources": [{"source_id": "windows-uninstall-64", "platform": "windows",
                                  "status": "complete", "observed_at": later.isoformat(), "record_count": 0,
                                  "truncated": False, "limitations": ["machine-scope-only"]}],
            "assets": [{"asset_id": "host-win-a", "hostname": "host-win-a.example.test",
                        "os": "Fictional Windows 1", "platform": "windows", "architecture": "amd64",
                        "components": []}]})
        acknowledgement = ingest(endpoint_envelope(payload=payload, context=context, received_at=later))
        main._run_canonical_inventory_evaluation(canonical_collection_id=acknowledgement.canonical_collection_id)
        removed = git_match()
        self.assertEqual(removed["match_status"], "not-affected")
        self.assertEqual(removed["reason_codes"], ["component-removed-by-complete-inventory"])
        self.assertIsNotNone(removed["resolved_at"])
        # The removal is verified evidence for the current revision, and it resolves the finding, even
        # though the asset has no component left and the run read no advisory content.
        self.assertEqual(removed["advisory_evidence_state"], "verified")
        self.assertEqual(finding(), [{"status": "resolved", "evidence_state": "verified"}])
        # As in the baseline, a removal the stale pass decides is an applicability change, never verified
        # remediation (CTEM_REMEDIATION_VERIFICATION.md, Evidence consistency).
        self.assertEqual(self.rows("SELECT resolution_basis FROM finding_resolution_evidence WHERE finding_id = :f",
                                   f=finding_id), [{"resolution_basis": "applicability-not-affected"}])

    def test_a_completion_failure_applies_no_match_and_the_retry_applies_once(self) -> None:
        from app.vulnerability_service import evaluate_vulnerabilities

        a, b = self.LIFECYCLE_A, self.LIFECYCLE_B
        _, default_b = self.lifecycle_defaults()
        self.lifecycle_sites("site-a")
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, severity="medium", cvss=5.5, fixed="1.2.0"), default_b)
        before = {record: self.pair_state("site-a", record) for record in (a, b)}
        with self.database_engine.begin() as connection:
            connection.execute(text(
                "CREATE FUNCTION oaw_test_refuse_completion() RETURNS trigger LANGUAGE plpgsql AS "
                "$$ BEGIN RAISE EXCEPTION 'injected completion failure'; END $$"))
            connection.execute(text(
                "CREATE TRIGGER oaw_test_refuse_completion BEFORE UPDATE ON vulnerability_evaluation_runs "
                "FOR EACH ROW WHEN (NEW.status = 'completed') EXECUTE FUNCTION oaw_test_refuse_completion()"))
        try:
            with self.assertRaises(DBAPIError):
                evaluate_vulnerabilities(trigger_type="manual", advisory_id=self.advisory_id(a))
        finally:
            with self.database_engine.begin() as connection:
                connection.execute(text("DROP TRIGGER oaw_test_refuse_completion ON vulnerability_evaluation_runs"))
                connection.execute(text("DROP FUNCTION oaw_test_refuse_completion()"))
        self.assertEqual(self.rows("SELECT status FROM vulnerability_evaluation_runs ORDER BY started_at DESC LIMIT 1"),
                         [{"status": "failed"}])
        for record in (a, b):
            self.assert_pair_intact(before[record], self.pair_state("site-a", record), record)
        retry = self.reevaluate(a)
        moved = self.pair_state("site-a", a)
        self.assertEqual((len(moved["history"]), moved["history"][-1]["evaluation_run_id"],
                          moved["history"][-1]["current_status"]),
                         (len(before[a]["history"]) + 1, retry.run_id, "fixed"))

    def test_a_first_match_is_never_written_from_a_superseded_component_observation(self) -> None:
        from app.vulnerability_service import evaluate_vulnerabilities
        from app.vulnerability_store import SqlVulnerabilityStore

        a = self.LIFECYCLE_A
        unrelated = self.lifecycle_advisory("OAW-SYNTHETIC-2099-0199", name="oaw-unrelated-lib")
        def written(site: str) -> list[dict[str, Any]]:
            return self.rows("SELECT vm.match_status, vm.installed_version, vm.last_run_id "
                             "FROM vulnerability_matches vm JOIN advisories ad ON ad.advisory_id = vm.advisory_id "
                             "WHERE vm.site_id = :s AND ad.source_record_id = :r", s=site, r=a)

        earlier = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=40)
        cases = (("site-a", "1.4.2", "3.1.0", "fixed"), ("site-b", "3.1.0", "1.4.2", "affected"))
        for site, stale_version, current_version, expected in cases:
            with self.subTest(site=site, stale=stale_version, current=current_version):
                self.import_lifecycle_catalog(unrelated)
                self.ingest_linux_packages(site, earlier, {self.FIXTURE_PACKAGE: stale_version}, f"lin-{site}-rc-0")
                stale = SqlVulnerabilityStore().components_for_matching(site_id=site)
                # A newer complete inventory supersedes the observation the run read.
                self.ingest_linux_packages(site, earlier + timedelta(minutes=10),
                                           {self.FIXTURE_PACKAGE: current_version}, f"lin-{site}-rc-1")
                self.import_lifecycle_catalog(self.lifecycle_advisory(a), unrelated)
                before = written(site)
                fenced = evaluate_vulnerabilities(trigger_type="manual", site_id=site, components=stale,
                                                  raise_finding_errors=True)
                # The superseded observation decides nothing: the pair is exactly
                # as the current observation left it (site A: no first match at all).
                self.assertEqual(written(site), before)
                self.assertNotIn(fenced.run_id, [row["last_run_id"] for row in written(site)])
                if site == "site-a":
                    self.assertEqual(before, [])
                evaluate_vulnerabilities(trigger_type="manual", site_id=site, raise_finding_errors=True)
                self.assertEqual(self.match_view(site, a)["match_status"], expected)
        # A presence-only reobservation of the same version does not fence the run that read it.
        stale = SqlVulnerabilityStore().components_for_matching(site_id="site-a")
        self.ingest_linux_packages("site-a", earlier + timedelta(minutes=20), {self.FIXTURE_PACKAGE: "3.1.0"},
                                   "lin-site-a-rc-2")
        run = evaluate_vulnerabilities(trigger_type="manual", site_id="site-a", components=stale,
                                       raise_finding_errors=True)
        self.assertEqual(written("site-a"), [{"match_status": "fixed", "installed_version": "3.1.0",
                                              "last_run_id": run.run_id}])

    def test_a_concurrent_newer_observation_fences_a_run_that_read_the_older_one(self) -> None:
        """Two connections: the inventory commits after the run read the component and before it writes."""

        from app import vulnerability_store
        from app.vulnerability_service import evaluate_vulnerabilities

        a = self.LIFECYCLE_A
        unrelated = self.lifecycle_advisory("OAW-SYNTHETIC-2099-0199", name="oaw-unrelated-lib")
        self.import_lifecycle_catalog(unrelated)
        earlier = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=40)
        self.ingest_linux_packages("site-a", earlier, {self.FIXTURE_PACKAGE: "1.4.2"}, "lin-site-a-rc-c0")
        self.import_lifecycle_catalog(self.lifecycle_advisory(a), unrelated)
        read_done, inventory_done = threading.Event(), threading.Event()
        original = vulnerability_store.SqlVulnerabilityStore.components_for_matching
        errors: list[BaseException] = []

        def paused(store: Any, **kwargs: Any) -> Any:
            rows = original(store, **kwargs)
            read_done.set()
            inventory_done.wait(60)
            return rows

        results: list[Any] = []

        def run() -> None:
            try:
                results.append(evaluate_vulnerabilities(trigger_type="manual", site_id="site-a",
                                                        raise_finding_errors=True, update_findings=False))
            except BaseException as exc:  # noqa: BLE001 - reported below
                errors.append(exc)

        def pair() -> list[dict[str, Any]]:
            return self.rows("SELECT vm.match_status, vm.installed_version, vm.last_run_id, vm.evaluated_at "
                             "FROM vulnerability_matches vm JOIN advisories ad ON ad.advisory_id = vm.advisory_id "
                             "WHERE vm.site_id = 'site-a' AND ad.source_record_id = :r", r=a)

        before = pair()

        with patch.object(vulnerability_store.SqlVulnerabilityStore, "components_for_matching", paused):
            worker = threading.Thread(target=run)
            worker.start()
            self.assertTrue(read_done.wait(60))
        # The run holds the 1.4.2 observation; the newer inventory is projected
        # and commits, without its own post-ingestion vulnerability pass.
        with patch("app.main.evaluate_vulnerabilities"):
            self.ingest_linux_packages("site-a", earlier + timedelta(minutes=10), {self.FIXTURE_PACKAGE: "3.1.0"},
                                       "lin-site-a-rc-c1")
        inventory_done.set()
        worker.join(60)
        self.assertEqual(errors, [])
        # The newer observation is committed.
        self.assertEqual(
            [row["normalized_version"] for row in self.rows(
                "SELECT normalized_version FROM asset_components WHERE site_id = 'site-a' AND active "
                "AND normalized_name = :n", n=self.FIXTURE_PACKAGE)],
            ["3.1.0"])
        # The run that read 1.4.2 wrote nothing: the pair is as it was before it.
        self.assertEqual(pair(), before)
        self.assertNotIn(results[0].run_id, [row["last_run_id"] for row in pair()])
        # A run that reads the current observation decides it.
        evaluate_vulnerabilities(trigger_type="manual", site_id="site-a", update_findings=False)
        self.assertEqual([(row["match_status"], row["installed_version"]) for row in pair()], [("fixed", "3.1.0")])

    def test_a_match_page_its_total_and_its_exploitation_evidence_come_from_one_snapshot(self) -> None:
        from sqlalchemy import event

        from app.database import get_engine
        from app.vulnerability_store import SqlVulnerabilityStore

        a, b = self.LIFECYCLE_A, self.LIFECYCLE_B
        _, default_b = self.lifecycle_defaults()
        self.lifecycle_sites("site-a", advisories=(self.lifecycle_advisory(a, aliases=[self.KEV_RANSOMWARE]),
                                                   default_b))
        self.kev_import("catalog-v1.json", sequence=1)
        self.reevaluate(a)
        b_match = self.pair_state("site-a", b)["match"]["match_id"]
        engine = get_engine()
        fired: list[bool] = []

        def interleave(connection: Any, cursor: Any, statement: str, *args: Any) -> None:
            if fired or "FROM vulnerability_matches vm" not in statement:
                return
            fired.append(True)
            # Another transaction commits a KEV deactivation and a removed match after the first read.
            with self.database_engine.begin() as other:
                other.execute(text("UPDATE kev_catalog_imports SET active = FALSE"))
                other.execute(text("DELETE FROM vulnerability_priority_factors WHERE match_id = :m"), {"m": b_match})
                other.execute(text("DELETE FROM vulnerability_matches WHERE match_id = :m"), {"m": b_match})

        event.listen(engine, "after_cursor_execute", interleave)
        try:
            page = SqlVulnerabilityStore().list_matches(site_id="site-a", limit=10)
        finally:
            event.remove(engine, "after_cursor_execute", interleave)
        self.assertEqual(fired, [True])
        self.assertEqual((page["total"], len(page["items"])), (2, 2))
        (item_a,) = [item for item in page["items"] if item["advisory_id"] == self.advisory_id(a)]
        self.assertEqual(item_a["kev"]["status"], "known_exploited_ransomware")

    def test_protected_reads_and_the_advisor_present_only_current_exploitation_evidence(self) -> None:
        from app import ai_advisor

        a = self.LIFECYCLE_A
        _, default_b = self.lifecycle_defaults()
        self.lifecycle_sites("site-a", "site-b",
                             advisories=(self.lifecycle_advisory(a, aliases=[self.KEV_RANSOMWARE]), default_b))
        self.kev_import("catalog-v1.json", sequence=1)
        self.reevaluate(a)
        admin = self.admin()
        _, rita = self.ready_operator(admin, "rita", site="site-a", role="responder")
        finding_id = self.rows("SELECT finding_id FROM findings f WHERE f.site_id = 'site-a' AND "
                               "f.rule_id = 'vulnerable-component' AND f.title LIKE 'KEV%'")[0]["finding_id"]

        def exposure() -> dict[str, Any]:
            items = self.body(rita, "/critical-exposures?site_id=site-a")["items"]
            return next(item for item in items if item["finding_id"] == finding_id)

        self.assertEqual(exposure()["exploitation"]["active"]["state"], "reported-in-kev")
        site_b_before = self.findings_snapshot("site_id = 'site-b'")
        # The alias is withdrawn from site A's advisory and reevaluated.
        self.import_lifecycle_catalog(self.lifecycle_advisory(a), default_b)
        self.reevaluate(a)
        item = exposure()
        self.assertEqual(item["exploitation"]["active"]["state"], "unknown")
        self.assertIn("ADVISORY_KEV_LINKAGE_MISSING", item["unknowns"])
        self.assertNotIn("EXPLOITATION_REPORTED_IN_KEV", item["priority_basis"])
        # The evidence export carries the same current exploitation evidence.
        as_of = item["as_of"].replace("+", "%2B")
        for blinded in ("false", "true"):
            packet = self.body(rita, f"/critical-exposures/{finding_id}/evaluation-packet?as_of={as_of}"
                                     f"&blinded={blinded}")
            self.assertEqual((packet["exploitation"]["active"]["state"], packet["exploitation"]["active"]["evidence"]),
                             ("unknown", []))
            self.assertNotIn(self.KEV_RANSOMWARE, json.dumps(packet))
        finding = self.body(rita, f"/findings/{finding_id}")
        self.assertNotIn("kev", json.dumps(finding).lower())
        captured: list[dict[str, Any]] = []
        generate = ai_advisor.DeterministicDemoProvider.generate

        def recording(provider: Any, *, question: str, context: dict[str, Any]) -> Any:
            captured.append(json.loads(json.dumps(context, default=str)))
            return generate(provider, question=question, context=context)

        with patch.object(ai_advisor.DeterministicDemoProvider, "generate", recording):
            reply = self.ask(rita, {"question": "Why does this finding matter?", "site_id": "site-a",
                                    "finding_id": finding_id})
        self.assertEqual(reply.status, 200, reply.body)
        serialized = json.dumps({"context": captured[-1], "reply": reply.body})
        # No stale exploitation evidence: not the CVE, its KEV evidence, the
        # ransomware reason or the ransomware statement (fixed disclaimers
        # that mention ransomware are not evidence).
        for stale in (self.KEV_RANSOMWARE, "kev-prioritization", "EXPLOITATION_RANSOMWARE_KNOWN",
                      "confirmed ransomware campaign use"):
            self.assertNotIn(stale, serialized)
        # Site B was reevaluated for the same advisory; nothing else of it changed.
        self.assertEqual([f["status"] for f in self.pair_state("site-b", a)["finding"]], ["active"])
        after_b = self.findings_snapshot("site_id = 'site-b' AND rule_id <> 'vulnerable-component'")
        self.assertEqual(after_b[0], [row for row in site_b_before[0] if row["rule_id"] != "vulnerable-component"])


if __name__ == "__main__":
    unittest.main()
