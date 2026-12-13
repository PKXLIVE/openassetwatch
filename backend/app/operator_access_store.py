"""PostgreSQL persistence for operator access.

Accounts, site grants, sessions and the append-only audit live in the tables
from migration 0011. Every transaction runs at READ COMMITTED. Account
administration takes one transaction-scoped advisory lock, so changes to
accounts and grants are serialized: the last-administrator rule and the
acting administrator's own standing are checked under that lock, after any
concurrent change has committed.

A session is valid only while its row is unrevoked, inside both its idle and
absolute expiry, and its account is active. That is checked in the same
statement that reads it, so a revocation or a disabled account takes effect on
the next request.

Login, reauthentication and password change each count earlier failures,
verify the password and record the outcome in one transaction that holds
transaction-scoped advisory locks for the username and client address, or for
the operator. Concurrent attempts, from any number of processes, therefore see
each other's failures and cannot pass a limit together. Reauthentication and
password change also lock the account and the presented session, so a
rotation applies only to the credential the request presented and verified.
They, and the extension of the idle expiry after activity, read the database
clock only once the session row is locked and the password work is done, and
refuse, changing nothing, a session that has reached either expiry by then.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta
from typing import Any, Callable

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from .operator_access import (
    ABSOLUTE_TIMEOUT,
    IDLE_TIMEOUT,
    OperatorAccessError,
    hash_password,
    needs_rehash,
    new_csrf_nonce,
    new_operator_id,
    new_session_id,
    new_session_token,
    session_current,
    token_digest,
    unknown_account_hash,
    verify_password,
)

Clock = Callable[[Any], datetime]

# Single-key advisory lock serializing account administration.
_ADMINISTRATION_LOCK = int.from_bytes(hashlib.sha256(b"openassetwatch:operator-access:v1").digest()[:8],
                                      byteorder="big", signed=True)
MAX_ACTIVE_SESSIONS = 20
FAILURE_WINDOW = timedelta(minutes=15)
MAX_ACCOUNT_LOGIN_FAILURES = 5
MAX_CLIENT_LOGIN_FAILURES = 20
MAX_SECRET_FAILURES = 5


def _limit_lock(name: str) -> int:
    """Advisory lock key for one failure count, such as one username or one client address."""

    return int.from_bytes(hashlib.sha256(f"openassetwatch:operator-access:limit:v1|{name}".encode("utf-8"))
                          .digest()[:8], byteorder="big", signed=True)

_ACCOUNT_COLUMNS = (
    "operator_id, username, display_name, password_hash, status, administrator, must_change_password, "
    "revision, created_at, updated_at, password_changed_at, last_login_at"
)
_SESSION_COLUMNS = (
    "s.session_id, s.operator_id, s.csrf_nonce, s.created_at, s.authenticated_at, s.last_seen_at, "
    "s.idle_expires_at, s.expires_at"
)
_ACTIVE_SESSION = (
    "s.revoked_at IS NULL AND s.idle_expires_at > :now AND s.expires_at > :now"
)


def database_clock(connection: Any) -> datetime:
    return connection.execute(text("SELECT clock_timestamp()")).scalar_one()


def attempt_key(username: str) -> str:
    """Key under which refused logins for one username are counted."""

    return hashlib.sha256(f"oaw-login-attempt-v1|{username}".encode("utf-8")).hexdigest()


def _not_found() -> OperatorAccessError:
    return OperatorAccessError(404, None, "operator not found")


class SqlOperatorAccessStore:
    def __init__(self, *, clock: Clock = database_clock) -> None:
        self._clock = clock

    @staticmethod
    def _engine():
        from .database import get_engine

        return get_engine()

    def _transaction(self):
        return self._engine().execution_options(isolation_level="READ COMMITTED").begin()

    def now(self) -> datetime:
        with self._transaction() as connection:
            return self._clock(connection)

    # ----- audit -------------------------------------------------------------

    @staticmethod
    def _event(connection: Any, *, at: datetime, event_type: str, outcome: str, operator_id: str | None = None,
               subject_operator_id: str | None = None, site_id: str | None = None,
               client_address: str | None = None, attempt: str | None = None, reason: str | None = None) -> None:
        connection.execute(
            text(
                "INSERT INTO operator_auth_events (occurred_at, event_type, operator_id, subject_operator_id, "
                "site_id, client_address, outcome, attempt_key, reason) VALUES (:at, :event_type, :operator_id, "
                ":subject, :site_id, :client, :outcome, :attempt, :reason)"
            ),
            {"at": at, "event_type": event_type, "operator_id": operator_id, "subject": subject_operator_id,
             "site_id": site_id, "client": client_address, "outcome": outcome, "attempt": attempt,
             "reason": reason},
        )

    def record_event(self, **fields: Any) -> None:
        with self._transaction() as connection:
            self._event(connection, at=self._clock(connection), **fields)

    # ----- abuse controls ----------------------------------------------------

    @staticmethod
    def _serialize(connection: Any, *names: str) -> None:
        """Take the transaction-scoped locks that serialize attempts sharing a failure count.

        Each attempt counts failures, verifies and records its outcome while
        holding these locks, so concurrent attempts from any number of
        processes see each other's committed failures. Keys are taken in
        sorted order, so two attempts never wait on each other in a cycle.
        """

        for key in sorted({_limit_lock(name) for name in names}):
            connection.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": key})

    @staticmethod
    def _retry_after(connection: Any, now: datetime, where: str, params: dict[str, Any], limit: int) -> int | None:
        """Seconds until the oldest counted failure leaves the window, once ``limit`` are inside it."""

        rows = connection.execute(
            text(f"SELECT occurred_at FROM operator_auth_events WHERE {where} AND occurred_at > :since "
                 "ORDER BY occurred_at DESC LIMIT :limit"),
            {**params, "since": now - FAILURE_WINDOW, "limit": limit},
        ).scalars().all()
        if len(rows) < limit:
            return None
        return max(1, int((rows[-1] + FAILURE_WINDOW - now).total_seconds()) + 1)

    @staticmethod
    def _rate_limited(wait: int | None) -> None:
        if wait is not None:
            raise OperatorAccessError(429, "rate_limited", "too many attempts; wait and retry", retry_after=wait)

    def _current_time(self, connection: Any, session: dict[str, Any]) -> datetime | None:
        """The database time now, or None if the locked ``session`` has reached either expiry.

        The caller holds the session row, so its expiries cannot change; only
        time can. Read the clock after any waiting or hashing, and use the time
        returned for every write that follows.
        """

        now = self._clock(connection)
        return now if session_current(session["idle_expires_at"], session["expires_at"], now) else None

    def _secret_attempt(self, connection: Any, context: dict[str, Any]
                        ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Serialize, enforce the per-operator limit, and lock the account and the presented session.

        Returns the locked account and session, or ``(None, None)`` when the
        session is no longer the one presented: it was rotated or revoked, it
        reached its idle or absolute expiry by the time both rows were locked,
        or its account is no longer active. The caller checks the expiry again,
        with ``_current_time``, after verifying the password.
        """

        operator_id = context["operator_id"]
        self._serialize(connection, f"secret|{operator_id}")
        now = self._clock(connection)
        self._rate_limited(self._retry_after(
            connection, now,
            "event_type IN ('reauthentication-failed', 'password-change-failed') AND operator_id = :operator",
            {"operator": operator_id}, MAX_SECRET_FAILURES))
        account = connection.execute(
            text("SELECT password_hash FROM operator_accounts WHERE operator_id = :id AND status = 'active' "
                 "FOR UPDATE"),
            {"id": operator_id},
        ).mappings().first()
        session = connection.execute(
            text("SELECT s.idle_expires_at, s.expires_at FROM operator_sessions s WHERE s.session_id = :id "
                 "AND s.operator_id = :operator AND s.token_digest = :digest AND s.revoked_at IS NULL FOR UPDATE"),
            {"id": context["session_id"], "operator": operator_id, "digest": token_digest(context["token"])},
        ).mappings().first()
        if account is None or session is None or self._current_time(connection, session) is None:
            return None, None
        return dict(account), dict(session)

    @staticmethod
    def _rotate(connection: Any, session_id: str, now: datetime) -> str:
        token = new_session_token()
        connection.execute(
            text("UPDATE operator_sessions s SET token_digest = :digest, csrf_nonce = :nonce, "
                 "authenticated_at = :now, last_seen_at = :now, "
                 "idle_expires_at = LEAST(CAST(:now AS TIMESTAMPTZ) + :idle, s.expires_at) "
                 "WHERE s.session_id = :id"),
            {"digest": token_digest(token), "nonce": new_csrf_nonce(), "now": now, "idle": IDLE_TIMEOUT,
             "id": session_id},
        )
        return token

    # ----- login and sessions ------------------------------------------------

    def _insert_session(self, connection: Any, *, operator_id: str, now: datetime, client_address: str | None,
                        user_agent: str | None) -> str:
        token = new_session_token()
        connection.execute(
            text(
                "INSERT INTO operator_sessions (session_id, operator_id, token_digest, csrf_nonce, created_at, "
                "authenticated_at, last_seen_at, idle_expires_at, expires_at, client_address, user_agent) VALUES "
                "(:session_id, :operator_id, :digest, :nonce, :now, :now, :now, :idle, :expires, :client, :agent)"
            ),
            {"session_id": new_session_id(), "operator_id": operator_id, "digest": token_digest(token),
             "nonce": new_csrf_nonce(), "now": now, "idle": now + IDLE_TIMEOUT, "expires": now + ABSOLUTE_TIMEOUT,
             "client": client_address, "agent": user_agent},
        )
        return token

    def login(self, username: str | None, password: str, *, attempt: str, client_address: str | None,
              user_agent: str | None) -> str:
        """Verify a login and open a session; returns the cookie token.

        Counting earlier failures, verifying the password and recording the
        outcome happen in one transaction, serialized per username and per
        client address, so concurrent attempts cannot pass the limit together.
        A password stored at an earlier hash cost is rehashed at the current one.
        """

        with self._transaction() as connection:
            self._serialize(connection, f"login-account|{attempt}",
                            *((f"login-client|{client_address}",) if client_address is not None else ()))
            now = self._clock(connection)
            waits = [self._retry_after(connection, now, "event_type = 'login-failed' AND attempt_key = :key",
                                       {"key": attempt}, MAX_ACCOUNT_LOGIN_FAILURES)]
            if client_address is not None:
                waits.append(self._retry_after(
                    connection, now, "event_type = 'login-failed' AND client_address = :client",
                    {"client": client_address}, MAX_CLIENT_LOGIN_FAILURES))
            present = [wait for wait in waits if wait is not None]
            self._rate_limited(max(present) if present else None)
            account = connection.execute(
                text(f"SELECT {_ACCOUNT_COLUMNS} FROM operator_accounts WHERE username = :username FOR UPDATE"),
                {"username": username},
            ).mappings().first() if username else None
            verified = verify_password(password, account["password_hash"] if account else unknown_account_hash())
            if not verified or account is None or account["status"] != "active":
                self._event(connection, at=now, event_type="login-failed", outcome="refused",
                            operator_id=account["operator_id"] if account else None,
                            client_address=client_address, attempt=attempt)
                token = None
            else:
                operator_id = account["operator_id"]
                if needs_rehash(account["password_hash"]):
                    connection.execute(
                        text("UPDATE operator_accounts SET password_hash = :hash WHERE operator_id = :id"),
                        {"hash": hash_password(password), "id": operator_id})
                token = self._insert_session(connection, operator_id=operator_id, now=now,
                                             client_address=client_address, user_agent=user_agent)
                connection.execute(
                    text(
                        "UPDATE operator_sessions SET revoked_at = :now, revocation_reason = 'session-limit' "
                        "WHERE session_id IN (SELECT s.session_id FROM operator_sessions s WHERE s.operator_id = :id "
                        f"AND {_ACTIVE_SESSION} ORDER BY s.created_at DESC, s.session_id DESC OFFSET :keep)"
                    ),
                    {"now": now, "id": operator_id, "keep": MAX_ACTIVE_SESSIONS},
                )
                connection.execute(text("UPDATE operator_accounts SET last_login_at = :now WHERE operator_id = :id"),
                                   {"now": now, "id": operator_id})
                self._event(connection, at=now, event_type="login-succeeded", outcome="succeeded",
                            operator_id=operator_id, client_address=client_address)
        if token is None:
            raise OperatorAccessError(401, "invalid_credentials", "invalid username or password")
        return token

    def resolve_session(self, token: str) -> dict[str, Any] | None:
        """The active session for a cookie token with its account, or None. Reading is not activity."""

        account = "a.username, a.display_name, a.administrator, a.must_change_password, a.status"
        with self._transaction() as connection:
            now = self._clock(connection)
            row = connection.execute(
                text(f"SELECT {_SESSION_COLUMNS}, {account} FROM operator_sessions s "
                     f"JOIN operator_accounts a ON a.operator_id = s.operator_id "
                     f"WHERE s.token_digest = :digest AND a.status = 'active' AND {_ACTIVE_SESSION}"),
                {"digest": token_digest(token), "now": now},
            ).mappings().first()
            if row is None:
                return None
            context = dict(row)
            context["now"] = now
            return context

    def record_activity(self, session_id: str, token: str) -> None:
        """Extend the idle expiry after a request that succeeded, never past the absolute expiry.

        Only the session presented is extended, and only if it is still inside
        both expiries at the database time read after its row is locked, so a
        wait for the row cannot extend it from an earlier time.
        """

        with self._transaction() as connection:
            session = connection.execute(
                text("SELECT s.idle_expires_at, s.expires_at FROM operator_sessions s WHERE s.session_id = :id "
                     "AND s.token_digest = :digest AND s.revoked_at IS NULL FOR UPDATE"),
                {"id": session_id, "digest": token_digest(token)},
            ).mappings().first()
            now = self._current_time(connection, session) if session is not None else None
            if now is None:
                return
            connection.execute(
                text("UPDATE operator_sessions s SET last_seen_at = :now, "
                     "idle_expires_at = LEAST(CAST(:now AS TIMESTAMPTZ) + :idle, s.expires_at) "
                     "WHERE s.session_id = :id"),
                {"now": now, "idle": IDLE_TIMEOUT, "id": session_id},
            )

    def view_sites(self, operator_id: str, administrator: bool) -> list[dict[str, Any]]:
        """Sites for the session view: every site for an administrator, else the granted ones."""

        with self._transaction() as connection:
            if administrator:
                rows = connection.execute(
                    text("SELECT site_id, name, 'reviewer' AS role FROM sites ORDER BY site_id")).mappings().all()
            else:
                rows = connection.execute(
                    text("SELECT g.site_id, s.name, g.role FROM operator_site_grants g JOIN sites s "
                         "ON s.site_id = g.site_id WHERE g.operator_id = :id ORDER BY g.site_id"),
                    {"id": operator_id},
                ).mappings().all()
            return [dict(row) for row in rows]

    def end_session(self, session_id: str, *, reason: str, operator_id: str, client_address: str | None) -> None:
        with self._transaction() as connection:
            now = self._clock(connection)
            connection.execute(
                text("UPDATE operator_sessions SET revoked_at = :now, revocation_reason = :reason "
                     "WHERE session_id = :id AND revoked_at IS NULL"),
                {"now": now, "reason": reason, "id": session_id},
            )
            self._event(connection, at=now, event_type="logout", outcome="succeeded", operator_id=operator_id,
                        client_address=client_address)

    def reauthenticate(self, context: dict[str, Any], password: str, *, client_address: str | None) -> str | None:
        """Verify the password and rotate the session's cookie and CSRF token in one transaction.

        The password is verified against the account row and the rotation
        applies to the session row, both locked, and only if the session still
        has the credential the request presented and is inside both expiries
        at the database time read after verification. Returns the new cookie
        token, or None, changing nothing, if the session was rotated, revoked
        or expired meanwhile. Raises ``invalid_credentials`` after recording
        the refusal.
        """

        with self._transaction() as connection:
            account, session = self._secret_attempt(connection, context)
            if account is None:
                return None
            verified = verify_password(password, account["password_hash"])
            now = self._current_time(connection, session)
            if now is None:
                return None
            if not verified:
                self._event(connection, at=now, event_type="reauthentication-failed", outcome="refused",
                            operator_id=context["operator_id"], client_address=client_address)
                token = None
            else:
                token = self._rotate(connection, context["session_id"], now)
                self._event(connection, at=now, event_type="reauthentication-succeeded", outcome="succeeded",
                            operator_id=context["operator_id"], client_address=client_address)
        if token is None:
            raise OperatorAccessError(401, "invalid_credentials", "the password is not correct")
        return token

    def change_password(self, context: dict[str, Any], current_password: str, new_password: str, *,
                        client_address: str | None) -> str | None:
        """Verify the current password, set the new one, end the operator's other sessions and rotate this one.

        All of it happens in one transaction on the locked account and session
        rows, and only if the session still has the credential the request
        presented and is inside both expiries at the database time read after
        the passwords are verified and hashed. Returns the new cookie token, or
        None, changing nothing, if the session was rotated, revoked or expired
        meanwhile.
        """

        with self._transaction() as connection:
            account, session = self._secret_attempt(connection, context)
            if account is None:
                return None
            verified = verify_password(current_password, account["password_hash"])
            reused = verified and verify_password(new_password, account["password_hash"])
            new_hash = hash_password(new_password) if verified and not reused else None
            now = self._current_time(connection, session)
            if now is None:
                return None
            if not verified:
                self._event(connection, at=now, event_type="password-change-failed", outcome="refused",
                            operator_id=context["operator_id"], client_address=client_address)
                token = None
            else:
                if reused:
                    raise OperatorAccessError(400, "password_policy",
                                              "the new password must differ from the current one")
                connection.execute(
                    text("UPDATE operator_accounts SET password_hash = :hash, must_change_password = FALSE, "
                         "password_changed_at = :now, updated_at = :now, revision = revision + 1 "
                         "WHERE operator_id = :id"),
                    {"hash": new_hash, "now": now, "id": context["operator_id"]},
                )
                connection.execute(
                    text("UPDATE operator_sessions SET revoked_at = :now, revocation_reason = 'password-changed' "
                         "WHERE operator_id = :id AND session_id <> :current AND revoked_at IS NULL"),
                    {"now": now, "id": context["operator_id"], "current": context["session_id"]},
                )
                token = self._rotate(connection, context["session_id"], now)
                self._event(connection, at=now, event_type="password-changed", outcome="succeeded",
                            operator_id=context["operator_id"], client_address=client_address)
        if token is None:
            raise OperatorAccessError(401, "invalid_credentials", "the current password is not correct")
        return token

    def list_sessions(self, operator_id: str, current_session_id: str) -> list[dict[str, Any]]:
        with self._transaction() as connection:
            now = self._clock(connection)
            rows = connection.execute(
                text(f"SELECT s.session_id, s.created_at, s.last_seen_at, s.expires_at, s.client_address, "
                     f"s.user_agent FROM operator_sessions s WHERE s.operator_id = :id AND {_ACTIVE_SESSION} "
                     f"ORDER BY s.created_at DESC, s.session_id DESC"),
                {"id": operator_id, "now": now},
            ).mappings().all()
            return [{**dict(row), "current": row["session_id"] == current_session_id} for row in rows]

    def revoke_own_session(self, operator_id: str, session_id: str, *, client_address: str | None) -> bool:
        with self._transaction() as connection:
            now = self._clock(connection)
            changed = connection.execute(
                text(f"UPDATE operator_sessions s SET revoked_at = :now, revocation_reason = 'revoked' "
                     f"WHERE s.session_id = :session AND s.operator_id = :id AND {_ACTIVE_SESSION}"),
                {"now": now, "session": session_id, "id": operator_id},
            ).rowcount
            if changed != 1:
                return False
            self._event(connection, at=now, event_type="session-revoked", outcome="succeeded",
                        operator_id=operator_id, subject_operator_id=operator_id, client_address=client_address)
            return True

    # ----- account administration --------------------------------------------

    @staticmethod
    def _summary(connection: Any, row: dict[str, Any]) -> dict[str, Any]:
        sites = connection.execute(
            text("SELECT site_id, role FROM operator_site_grants WHERE operator_id = :id ORDER BY site_id"),
            {"id": row["operator_id"]},
        ).mappings().all()
        return {
            "operator_id": row["operator_id"], "username": row["username"], "display_name": row["display_name"],
            "status": row["status"], "administrator": row["administrator"],
            "must_change_password": row["must_change_password"], "sites": [dict(site) for site in sites],
            "revision": int(row["revision"]), "created_at": row["created_at"], "updated_at": row["updated_at"],
            "last_login_at": row["last_login_at"],
        }

    def list_operators(self, *, limit: int, offset: int, status: str | None) -> dict[str, Any]:
        where = "WHERE status = :status" if status else ""
        with self._transaction() as connection:
            total = connection.execute(text(f"SELECT count(*) FROM operator_accounts {where}"),
                                       {"status": status}).scalar_one()
            rows = connection.execute(
                text(f"SELECT {_ACCOUNT_COLUMNS} FROM operator_accounts {where} "
                     "ORDER BY username LIMIT :limit OFFSET :offset"),
                {"status": status, "limit": limit, "offset": offset},
            ).mappings().all()
            return {"items": [self._summary(connection, dict(row)) for row in rows], "total": int(total),
                    "limit": limit, "offset": offset}

    def get_operator(self, operator_id: str) -> dict[str, Any]:
        with self._transaction() as connection:
            row = connection.execute(text(f"SELECT {_ACCOUNT_COLUMNS} FROM operator_accounts WHERE operator_id = :id"),
                                     {"id": operator_id}).mappings().first()
            if row is None:
                raise _not_found()
            return self._summary(connection, dict(row))

    def _administer(self, actor_id: str, client_address: str | None, change: Callable[..., Any]):
        """Run ``change(connection, now)`` under the administration lock, as a still-active administrator."""

        with self._transaction() as connection:
            connection.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _ADMINISTRATION_LOCK})
            now = self._clock(connection)
            actor = connection.execute(
                text("SELECT status, administrator FROM operator_accounts WHERE operator_id = :id"),
                {"id": actor_id},
            ).mappings().first()
            if actor is None or actor["status"] != "active" or not actor["administrator"]:
                raise OperatorAccessError(403, "permission_denied", "this action is not allowed")
            return change(connection, now)

    @staticmethod
    def _locked_target(connection: Any, operator_id: str, expected_revision: int | None) -> dict[str, Any]:
        row = connection.execute(
            text(f"SELECT {_ACCOUNT_COLUMNS} FROM operator_accounts WHERE operator_id = :id FOR UPDATE"),
            {"id": operator_id},
        ).mappings().first()
        if row is None:
            raise _not_found()
        if expected_revision is not None and int(row["revision"]) != expected_revision:
            raise OperatorAccessError(409, "revision_conflict", "the operator changed; reload and retry")
        return dict(row)

    def advisor_configuration(self) -> dict[str, Any]:
        with self._transaction() as connection:
            return dict(connection.execute(text(
                "SELECT provider, model, revision FROM advisor_configuration WHERE singleton"
            )).mappings().one())

    def configure_advisor(self, actor_id: str, client_address: str | None, *,
                          provider: str, model: str | None, revision: int) -> dict[str, Any]:
        def change(connection, now):
            row = connection.execute(text(
                "UPDATE advisor_configuration SET provider=:provider, model=:model, revision=revision+1 "
                "WHERE singleton AND revision=:revision RETURNING provider, model, revision"
            ), {"provider": provider, "model": model, "revision": revision}).mappings().first()
            if row is None:
                raise OperatorAccessError(409, "revision_conflict", "configuration changed; reload and retry")
            self._event(connection, at=now, event_type="advisor-configuration", outcome="succeeded",
                        operator_id=actor_id, client_address=client_address,
                        reason=f"revision {row['revision']} provider {provider} model {model or 'none'}")
            return dict(row)
        return self._administer(actor_id, client_address, change)

    @staticmethod
    def _other_active_administrators(connection: Any, operator_id: str) -> int:
        return int(connection.execute(
            text("SELECT count(*) FROM operator_accounts WHERE status = 'active' AND administrator "
                 "AND operator_id <> :id"),
            {"id": operator_id},
        ).scalar_one())

    @staticmethod
    def _bump(connection: Any, operator_id: str, now: datetime, assignments: str = "",
              params: dict[str, Any] | None = None) -> None:
        connection.execute(
            text(f"UPDATE operator_accounts SET {assignments}{', ' if assignments else ''}"
                 "revision = revision + 1, updated_at = :now WHERE operator_id = :id"),
            {**(params or {}), "now": now, "id": operator_id},
        )

    @staticmethod
    def _revoke_all(connection: Any, operator_id: str, now: datetime, reason: str) -> None:
        connection.execute(
            text("UPDATE operator_sessions SET revoked_at = :now, revocation_reason = :reason "
                 "WHERE operator_id = :id AND revoked_at IS NULL"),
            {"now": now, "reason": reason, "id": operator_id},
        )

    def _reload(self, connection: Any, operator_id: str) -> dict[str, Any]:
        row = connection.execute(text(f"SELECT {_ACCOUNT_COLUMNS} FROM operator_accounts WHERE operator_id = :id"),
                                 {"id": operator_id}).mappings().one()
        return self._summary(connection, dict(row))

    def _insert_account(self, connection: Any, *, now: datetime, username: str, display_name: str,
                        password_hash: str, administrator: bool, must_change_password: bool) -> str:
        operator_id = new_operator_id()
        try:
            with connection.begin_nested():
                connection.execute(
                    text("INSERT INTO operator_accounts (operator_id, username, display_name, password_hash, status, "
                         "administrator, must_change_password, revision, created_at, updated_at, "
                         "password_changed_at) VALUES (:id, :username, :display_name, :hash, 'active', :admin, "
                         ":must_change, 1, :now, :now, :now)"),
                    {"id": operator_id, "username": username, "display_name": display_name, "hash": password_hash,
                     "admin": administrator, "must_change": must_change_password, "now": now},
                )
        except IntegrityError as exc:
            if getattr(exc.orig, "pgcode", None) == "23505":
                raise OperatorAccessError(409, "username_unavailable", "that username is not available") from exc
            raise
        return operator_id

    def create_operator(self, actor_id: str, *, username: str, display_name: str, password_hash: str,
                        administrator: bool, client_address: str | None) -> dict[str, Any]:
        def change(connection: Any, now: datetime) -> dict[str, Any]:
            operator_id = self._insert_account(connection, now=now, username=username, display_name=display_name,
                                               password_hash=password_hash, administrator=administrator,
                                               must_change_password=True)
            self._event(connection, at=now, event_type="operator-created", outcome="succeeded",
                        operator_id=actor_id, subject_operator_id=operator_id, client_address=client_address)
            if administrator:
                self._event(connection, at=now, event_type="administrator-granted", outcome="succeeded",
                            operator_id=actor_id, subject_operator_id=operator_id, client_address=client_address)
            return self._reload(connection, operator_id)

        return self._administer(actor_id, client_address, change)

    def change_status(self, actor_id: str, operator_id: str, *, expected_revision: int, status: str, reason: str,
                      client_address: str | None) -> dict[str, Any]:
        def change(connection: Any, now: datetime) -> dict[str, Any]:
            target = self._locked_target(connection, operator_id, expected_revision)
            if target["status"] == status:
                return self._summary(connection, target)
            if (status == "disabled" and target["administrator"]
                    and self._other_active_administrators(connection, operator_id) == 0):
                raise OperatorAccessError(409, "last_administrator", "this would leave no active administrator")
            self._bump(connection, operator_id, now, "status = :status", {"status": status})
            if status == "disabled":
                self._revoke_all(connection, operator_id, now, "operator-disabled")
            self._event(connection, at=now, event_type="operator-disabled" if status == "disabled" else "operator-enabled",
                        outcome="succeeded",
                        operator_id=actor_id, subject_operator_id=operator_id, client_address=client_address,
                        reason=reason)
            return self._reload(connection, operator_id)

        return self._administer(actor_id, client_address, change)

    def reset_password(self, actor_id: str, operator_id: str, *, expected_revision: int, password_hash: str,
                       client_address: str | None) -> dict[str, Any]:
        def change(connection: Any, now: datetime) -> dict[str, Any]:
            self._locked_target(connection, operator_id, expected_revision)
            self._bump(connection, operator_id, now,
                       "password_hash = :hash, must_change_password = TRUE, password_changed_at = :now",
                       {"hash": password_hash})
            self._revoke_all(connection, operator_id, now, "password-reset")
            self._event(connection, at=now, event_type="password-reset", outcome="succeeded", operator_id=actor_id,
                        subject_operator_id=operator_id, client_address=client_address)
            return self._reload(connection, operator_id)

        return self._administer(actor_id, client_address, change)

    def set_administrator(self, actor_id: str, operator_id: str, *, expected_revision: int, administrator: bool,
                          client_address: str | None) -> dict[str, Any]:
        def change(connection: Any, now: datetime) -> dict[str, Any]:
            target = self._locked_target(connection, operator_id, expected_revision)
            if target["administrator"] == administrator:
                return self._summary(connection, target)
            if (not administrator and target["status"] == "active"
                    and self._other_active_administrators(connection, operator_id) == 0):
                raise OperatorAccessError(409, "last_administrator", "this would leave no active administrator")
            self._bump(connection, operator_id, now, "administrator = :admin", {"admin": administrator})
            self._event(connection, at=now,
                        event_type="administrator-granted" if administrator else "administrator-revoked",
                        outcome="succeeded", operator_id=actor_id, subject_operator_id=operator_id,
                        client_address=client_address)
            return self._reload(connection, operator_id)

        return self._administer(actor_id, client_address, change)

    def set_site_grant(self, actor_id: str, operator_id: str, *, expected_revision: int, site_id: str, role: str,
                       client_address: str | None) -> dict[str, Any]:
        def change(connection: Any, now: datetime) -> dict[str, Any]:
            self._locked_target(connection, operator_id, expected_revision)
            if connection.execute(text("SELECT 1 FROM sites WHERE site_id = :site FOR SHARE"),
                                  {"site": site_id}).first() is None:
                raise OperatorAccessError(404, None, "site not found")
            connection.execute(
                text("INSERT INTO operator_site_grants (operator_id, site_id, role, granted_at) "
                     "VALUES (:id, :site, :role, :now) ON CONFLICT (operator_id, site_id) "
                     "DO UPDATE SET role = EXCLUDED.role, granted_at = EXCLUDED.granted_at"),
                {"id": operator_id, "site": site_id, "role": role, "now": now},
            )
            self._bump(connection, operator_id, now)
            self._event(connection, at=now, event_type="site-grant-set", outcome="succeeded", operator_id=actor_id,
                        subject_operator_id=operator_id, site_id=site_id, client_address=client_address,
                        reason=role)
            return self._reload(connection, operator_id)

        return self._administer(actor_id, client_address, change)

    def revoke_site_grant(self, actor_id: str, operator_id: str, *, expected_revision: int, site_id: str,
                          client_address: str | None) -> dict[str, Any]:
        def change(connection: Any, now: datetime) -> dict[str, Any]:
            self._locked_target(connection, operator_id, expected_revision)
            removed = connection.execute(
                text("DELETE FROM operator_site_grants WHERE operator_id = :id AND site_id = :site"),
                {"id": operator_id, "site": site_id},
            ).rowcount
            if removed != 1:
                raise OperatorAccessError(404, None, "site grant not found")
            self._bump(connection, operator_id, now)
            self._event(connection, at=now, event_type="site-grant-revoked", outcome="succeeded",
                        operator_id=actor_id, subject_operator_id=operator_id, site_id=site_id,
                        client_address=client_address)
            return self._reload(connection, operator_id)

        return self._administer(actor_id, client_address, change)

    def revoke_operator_sessions(self, actor_id: str, operator_id: str, *, reason: str,
                                 client_address: str | None) -> None:
        def change(connection: Any, now: datetime) -> None:
            self._locked_target(connection, operator_id, None)
            self._revoke_all(connection, operator_id, now, "revoked")
            self._event(connection, at=now, event_type="sessions-revoked", outcome="succeeded",
                        operator_id=actor_id, subject_operator_id=operator_id, client_address=client_address,
                        reason=reason)

        self._administer(actor_id, client_address, change)

    def list_events(self, *, limit: int, offset: int, operator_id: str | None) -> dict[str, Any]:
        where = "WHERE operator_id = :id OR subject_operator_id = :id" if operator_id else ""
        with self._transaction() as connection:
            total = connection.execute(text(f"SELECT count(*) FROM operator_auth_events {where}"),
                                       {"id": operator_id}).scalar_one()
            rows = connection.execute(
                text("SELECT event_id, occurred_at, event_type, operator_id, subject_operator_id, site_id, "
                     f"client_address, outcome FROM operator_auth_events {where} "
                     "ORDER BY event_id DESC LIMIT :limit OFFSET :offset"),
                {"id": operator_id, "limit": limit, "offset": offset},
            ).mappings().all()
            return {"items": [{**dict(row), "event_id": int(row["event_id"])} for row in rows],
                    "total": int(total), "limit": limit, "offset": offset}

    def bootstrap_administrator(self, *, username: str, display_name: str, password_hash: str) -> str:
        """Create the first administrator; refused once any active administrator exists."""

        with self._transaction() as connection:
            connection.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _ADMINISTRATION_LOCK})
            now = self._clock(connection)
            if self._other_active_administrators(connection, "") > 0:
                raise OperatorAccessError(409, "administrator_exists", "an active administrator already exists")
            operator_id = self._insert_account(connection, now=now, username=username, display_name=display_name,
                                               password_hash=password_hash, administrator=True,
                                               must_change_password=False)
            self._event(connection, at=now, event_type="administrator-bootstrapped", outcome="succeeded",
                        subject_operator_id=operator_id)
            return operator_id
