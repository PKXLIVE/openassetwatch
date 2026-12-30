"""Router connector lifecycle, collection and persistence (EXPERIMENTAL).

Lifecycle states (``router_connectors.status``):

    verification_pending --verify--> network_selection --select--> active
    active --provider refuses session--> reauthorization_required --reconnect--> verification_pending
    any --disconnect--> disconnected (session material erased)

Rules:

- A provider call never runs inside a database transaction. Each state change re-reads the row ``FOR UPDATE`` and
  applies only if the row is still in the state and session generation the call started from, so a concurrent
  disconnect or reconnect always wins over a late provider answer.
- Session material is sealed per generation (``router_connectors_secrets``). Verification codes and account
  identifiers are never stored; only a masked hint of the identifier is kept for display.
- Collection and "synchronize now" share one claim (``last_attempt_at``): at most one collection per connector at a
  time, and never more often than ``MIN_ATTEMPT_SPACING``.
- Collected inventory is admitted through canonical ingestion as ``authenticated-router-connector`` evidence
  (trust 70, below passive sensors), bound to the connector and its current session generation, which canonical
  ingestion re-verifies inside its own transaction.
- Every operation is read-only towards the provider and the router.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from sqlalchemy import text

from . import router_connectors as framework
from .router_connectors_secrets import SealedValueInvalid, SealingUnavailable, SessionSealer, load_sealer

CONNECTOR_ID = re.compile(r"^rtc_[0-9a-f]{32}$")
LOGIN_MAX = 254
CHALLENGE_LIFETIME = timedelta(minutes=10)
MAX_VERIFICATION_ATTEMPTS = 5
MIN_ATTEMPT_SPACING = timedelta(seconds=60)
DEFAULT_INTERVAL_SECONDS = 900
MAX_BACKOFF = timedelta(hours=6)
MAX_CONNECTORS_PER_SITE = 4
SNAPSHOTS_RETAINED = 48
STALE_CLAIM = timedelta(minutes=10)


class RouterConnectorError(Exception):
    def __init__(self, status: int, code: str, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.code = code
        self.detail = detail


def _guarded(call: Callable[[], Any]) -> Any:
    """Run one provider call; any failure other than a ProviderError becomes a fixed provider_error code."""

    try:
        return call()
    except framework.ProviderError:
        raise
    except Exception:
        raise framework.ProviderError("provider_error") from None


def _now() -> datetime:
    return datetime.now(timezone.utc)


def mask_login(login: str) -> str:
    """A display hint that never reveals the identifier: first character and domain for an address, last two
    digits for a number."""

    login = login.strip()
    if "@" in login:
        local, _, domain = login.rpartition("@")
        return f"{local[:1]}***@{domain[-40:]}" if local and domain else "***"
    digits = re.sub(r"\D", "", login)
    return f"***{digits[-2:]}" if len(digits) >= 4 else "***"


def _valid_login(login: Any) -> str:
    if type(login) is not str:
        raise RouterConnectorError(400, "invalid_login", "enter the account email address or mobile number")
    login = login.strip()
    email = re.fullmatch(r"[^\s@<>()\[\]\\,;:\"]{1,64}@[A-Za-z0-9.-]{1,189}\.[A-Za-z]{2,24}", login)
    phone = re.fullmatch(r"\+?[0-9][0-9 ().-]{5,24}", login)
    if len(login) > LOGIN_MAX or not (email or phone):
        raise RouterConnectorError(400, "invalid_login", "enter the account email address or mobile number")
    return re.sub(r"[ ().-]", "", login) if phone and not email else login


def _public(row: Any) -> dict[str, Any]:
    def iso(value: Any) -> str | None:
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if value else None

    return {
        "connector_id": row["connector_id"], "site_id": row["site_id"], "provider": row["provider"],
        "status": row["status"], "account_hint": row["account_hint"], "network_ref": row["network_ref"],
        "network_name": row["network_name"], "challenge_expires_at": iso(row["challenge_expires_at"]),
        "sync_interval_seconds": row["sync_interval_seconds"], "next_sync_at": iso(row["next_sync_at"]),
        "last_attempt_at": iso(row["last_attempt_at"]), "last_success_at": iso(row["last_success_at"]),
        "last_error_code": row["last_error_code"], "consecutive_failures": row["consecutive_failures"],
        "device_count": row["device_count"], "node_count": row["node_count"],
        "created_at": iso(row["created_at"]), "updated_at": iso(row["updated_at"]),
    }


_COLUMNS = """connector_id, site_id, provider, status, account_hint, network_ref, network_name, session_sealed,
    session_generation, challenge_expires_at, verification_attempts, sync_interval_seconds, next_sync_at,
    last_attempt_at, last_success_at, last_error_code, consecutive_failures, device_count, node_count,
    created_at, updated_at"""


class RouterConnectorStore:
    def __init__(self, *, engine_factory: Callable[[], Any] | None = None,
                 sealer_factory: Callable[[], SessionSealer] = load_sealer,
                 registry_factory: Callable[[], framework.ProviderRegistry] = framework.registry,
                 clock: Callable[[], datetime] = _now,
                 ingest: Callable[[Any], Any] | None = None) -> None:
        self._engine_factory = engine_factory
        self._sealer_factory = sealer_factory
        self._registry_factory = registry_factory
        self._clock = clock
        self._ingest = ingest

    # --- plumbing -----------------------------------------------------------------------------------------

    def _engine(self) -> Any:
        if self._engine_factory is not None:
            return self._engine_factory()
        from .database import get_engine

        return get_engine()

    def _tx(self) -> Any:
        return self._engine().execution_options(isolation_level="READ COMMITTED").begin()

    def _sealer(self) -> SessionSealer:
        try:
            return self._sealer_factory()
        except SealingUnavailable:
            raise RouterConnectorError(503, "connector_key_unavailable",
                                       "router connectors are not configured on this Control Tower") from None

    def _provider(self, provider_id: str) -> Any:
        try:
            return self._registry_factory().get(provider_id)
        except framework.ProviderError:
            raise RouterConnectorError(404, "provider_unavailable", "this router provider is not available") from None

    def providers(self) -> list[dict[str, Any]]:
        return self._registry_factory().descriptors()

    @staticmethod
    def _event(conn: Any, row: Any, event: str, actor: str, detail: str | None = None) -> None:
        conn.execute(text("""
            INSERT INTO router_connector_events (connector_id, site_id, event, actor, detail_code)
            VALUES (:c, :s, :e, :a, :d)"""),
                     dict(c=row["connector_id"], s=row["site_id"], e=event, a=actor[:160], d=detail))

    def _locked(self, conn: Any, site_id: str, connector_id: str, *, lock: bool = True) -> Any:
        if not CONNECTOR_ID.fullmatch(connector_id or ""):
            raise RouterConnectorError(404, "connector_not_found", "router connector not found")
        row = conn.execute(text(f"SELECT {_COLUMNS} FROM router_connectors "
                                "WHERE connector_id = :c AND site_id = :s" + (" FOR UPDATE" if lock else "")),
                           dict(c=connector_id, s=site_id)).mappings().one_or_none()
        if row is None:
            raise RouterConnectorError(404, "connector_not_found", "router connector not found")
        return row

    def _open(self, row: Any) -> str:
        try:
            return self._sealer().open(row["session_sealed"], connector_id=row["connector_id"],
                                       site_id=row["site_id"], provider=row["provider"],
                                       generation=row["session_generation"])
        except SealedValueInvalid:
            raise RouterConnectorError(409, "session_unreadable", "reconnect this router connector") from None

    def _sealed(self, session: str, row_ids: dict[str, str]) -> tuple[bytes, str]:
        generation = f"rcs_{secrets.token_hex(16)}"
        try:
            sealed = self._sealer().seal(session, generation=generation, **row_ids)
        except SealedValueInvalid:
            raise RouterConnectorError(502, "provider_session_invalid", "the provider returned an unusable session") from None
        return sealed, generation

    @staticmethod
    def _provider_failure(exc: framework.ProviderError) -> RouterConnectorError:
        messages = {
            "sign_in_refused": (400, "the provider did not accept this account identifier"),
            "verification_refused": (400, "the verification code was not accepted; check it and try again"),
            "rate_limited": (429, "the provider is limiting requests; wait a few minutes and try again"),
            "provider_unreachable": (502, "the provider could not be reached; try again later"),
            "session_rejected": (409, "the provider ended this session; reconnect the router connector"),
            "network_not_found": (404, "that network is no longer available to this account"),
        }
        status, detail = messages.get(exc.code, (502, "the provider returned an unexpected response"))
        return RouterConnectorError(status, exc.code, detail)

    # --- reads --------------------------------------------------------------------------------------------

    def list(self, site_ids: tuple[str, ...] | None) -> list[dict[str, Any]]:
        with self._tx() as conn:
            if site_ids is None:
                rows = conn.execute(text(f"SELECT {_COLUMNS} FROM router_connectors "
                                         "WHERE status <> 'disconnected' ORDER BY created_at")).mappings().all()
            else:
                rows = conn.execute(text(f"SELECT {_COLUMNS} FROM router_connectors WHERE site_id = ANY(:s) "
                                         "AND status <> 'disconnected' ORDER BY created_at"),
                                    dict(s=list(site_ids))).mappings().all()
        return [_public(row) for row in rows]

    def get(self, site_id: str, connector_id: str) -> dict[str, Any]:
        with self._tx() as conn:
            row = self._locked(conn, site_id, connector_id, lock=False)
        return _public(row)

    def latest_snapshot(self, site_id: str, connector_id: str) -> dict[str, Any] | None:
        with self._tx() as conn:
            self._locked(conn, site_id, connector_id, lock=False)
            row = conn.execute(text("""
                SELECT snapshot_id, collected_at, snapshot_sha256, device_count, node_count, canonical_collection_id,
                       snapshot
                FROM router_connector_snapshots WHERE connector_id = :c AND site_id = :s
                ORDER BY collected_at DESC LIMIT 1"""), dict(c=connector_id, s=site_id)).mappings().one_or_none()
        if row is None:
            return None
        snapshot = row["snapshot"] if isinstance(row["snapshot"], dict) else json.loads(row["snapshot"])
        return {"snapshot_id": row["snapshot_id"],
                "collected_at": row["collected_at"].astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
                "snapshot_sha256": row["snapshot_sha256"], "device_count": row["device_count"],
                "node_count": row["node_count"], "canonical_collection_id": row["canonical_collection_id"],
                "snapshot": snapshot}

    # --- sign-in ------------------------------------------------------------------------------------------

    def start(self, *, site_id: str, provider_id: str, login: Any, actor: str,
              connector_id: str | None = None) -> dict[str, Any]:
        """Request a verification code. With ``connector_id`` this reconnects an existing connector (its network
        selection is kept); otherwise it creates a new one."""

        provider = self._provider(provider_id)
        login = _valid_login(login)
        self._sealer()
        expected: tuple[str, str | None] | None = None
        if connector_id is not None:
            with self._tx() as conn:
                row = self._locked(conn, site_id, connector_id)
                if row["status"] == "disconnected":
                    raise RouterConnectorError(409, "connector_disconnected",
                                               "this connector was disconnected; connect the router again")
                if row["provider"] != provider_id:
                    raise RouterConnectorError(409, "provider_mismatch", "this connector uses a different provider")
                expected = (row["status"], row["session_generation"])
        else:
            with self._tx() as conn:
                self._check_capacity(conn, site_id)
        try:
            provisional = _guarded(lambda: provider.start_sign_in(login))
        except framework.ProviderError as exc:
            raise self._provider_failure(exc) from None
        now = self._clock()
        with self._tx() as conn:
            if connector_id is None:
                self._check_capacity(conn, site_id)
                connector_id = f"rtc_{secrets.token_hex(16)}"
                ids = dict(connector_id=connector_id, site_id=site_id, provider=provider_id)
                sealed, generation = self._sealed(provisional, ids)
                conn.execute(text("""
                    INSERT INTO router_connectors (connector_id, site_id, provider, status, account_hint, session_sealed,
                        session_generation, challenge_expires_at, created_by, created_at, updated_at,
                        sync_interval_seconds)
                    VALUES (:c, :s, :p, 'verification_pending', :h, :sealed, :g, :exp, :actor, :now, :now, :interval)"""),
                             dict(c=connector_id, s=site_id, p=provider_id, h=mask_login(login), sealed=sealed,
                                  g=generation, exp=now + CHALLENGE_LIFETIME, actor=actor[:160], now=now,
                                  interval=DEFAULT_INTERVAL_SECONDS))
                row = self._locked(conn, site_id, connector_id)
                self._event(conn, row, "sign_in_started", actor)
            else:
                row = self._locked(conn, site_id, connector_id)
                # A disconnect, reconnect or sign-in that committed while the provider answered always wins.
                if (row["status"], row["session_generation"]) != expected:
                    raise RouterConnectorError(409, "connector_changed", "this connector changed during sign-in; reload")
                ids = dict(connector_id=connector_id, site_id=site_id, provider=provider_id)
                sealed, generation = self._sealed(provisional, ids)
                conn.execute(text("""
                    UPDATE router_connectors SET status = 'verification_pending', account_hint = :h,
                        session_sealed = :sealed, session_generation = :g, challenge_expires_at = :exp,
                        verification_attempts = 0, last_error_code = NULL, updated_at = :now
                    WHERE connector_id = :c"""),
                             dict(c=connector_id, h=mask_login(login), sealed=sealed, g=generation,
                                  exp=now + CHALLENGE_LIFETIME, now=now))
                self._event(conn, row, "reconnect_started", actor)
            return _public(self._locked(conn, site_id, connector_id))

    def _check_capacity(self, conn: Any, site_id: str) -> None:
        """Serialize connector creation per site, erase expired sign-in requests and enforce the per-site limit."""

        conn.execute(text("SELECT pg_advisory_xact_lock(hashtextextended('oaw.router-connectors.site:' || :s, 0))"),
                     dict(s=site_id))
        expired = conn.execute(text(f"""
            UPDATE router_connectors
            SET status = CASE WHEN network_ref IS NULL THEN 'disconnected' ELSE 'reauthorization_required' END,
                session_sealed = NULL, session_generation = NULL, challenge_expires_at = NULL, next_sync_at = NULL,
                updated_at = :now
            WHERE site_id = :s AND status = 'verification_pending' AND challenge_expires_at <= :now
            RETURNING {_COLUMNS}"""), dict(s=site_id, now=self._clock())).mappings().all()
        for row in expired:
            self._event(conn, row, "sign_in_expired", "router-connector-cleanup")
        count = conn.execute(text("SELECT count(*) FROM router_connectors WHERE site_id = :s "
                                  "AND status <> 'disconnected'"), dict(s=site_id)).scalar_one()
        if count >= MAX_CONNECTORS_PER_SITE:
            raise RouterConnectorError(409, "connector_limit", "this site already has the maximum number of router connectors")

    def verify(self, *, site_id: str, connector_id: str, code: Any, actor: str) -> dict[str, Any]:
        if type(code) is not str or not framework.CODE.fullmatch(code.strip()):
            raise RouterConnectorError(400, "invalid_code", "enter the numeric verification code")
        code = code.strip()
        now = self._clock()
        with self._tx() as conn:
            row = self._locked(conn, site_id, connector_id)
            if row["status"] != "verification_pending":
                raise RouterConnectorError(409, "not_awaiting_code", "this connector is not waiting for a verification code")
            if row["challenge_expires_at"] is None or row["challenge_expires_at"] <= now:
                raise RouterConnectorError(410, "code_expired", "the verification request expired; request a new code")
            if row["verification_attempts"] >= MAX_VERIFICATION_ATTEMPTS:
                raise RouterConnectorError(429, "too_many_attempts", "too many attempts; request a new code")
            conn.execute(text("UPDATE router_connectors SET verification_attempts = verification_attempts + 1, "
                              "updated_at = :now WHERE connector_id = :c"), dict(c=connector_id, now=now))
            generation = row["session_generation"]
            provisional = self._open(row)
        provider = self._provider(row["provider"])
        try:
            session = _guarded(lambda: provider.complete_sign_in(provisional, code))
        except framework.ProviderError as exc:
            with self._tx() as conn:
                current = self._locked(conn, site_id, connector_id)
                if current["session_generation"] == generation:
                    self._event(conn, current, "verification_failed", actor, exc.code)
            raise self._provider_failure(exc) from None
        with self._tx() as conn:
            current = self._locked(conn, site_id, connector_id)
            if current["status"] != "verification_pending" or current["session_generation"] != generation:
                raise RouterConnectorError(409, "connector_changed", "this connector changed during sign-in; reload")
            sealed, new_generation = self._sealed(session, dict(connector_id=connector_id, site_id=site_id,
                                                                provider=current["provider"]))
            # A reconnect of a connector that already had a network resumes collection on it.
            resume = current["network_ref"] is not None
            conn.execute(text("""
                UPDATE router_connectors SET status = :status, session_sealed = :sealed, session_generation = :g,
                    challenge_expires_at = NULL, verification_attempts = 0, last_error_code = NULL,
                    consecutive_failures = 0, next_sync_at = CASE WHEN :resume THEN :now ELSE NULL END,
                    updated_at = :now
                WHERE connector_id = :c"""),
                         dict(c=connector_id, status="active" if resume else "network_selection", sealed=sealed,
                              g=new_generation, resume=resume, now=self._clock()))
            self._event(conn, current, "signed_in", actor)
            return _public(self._locked(conn, site_id, connector_id))

    # --- network selection --------------------------------------------------------------------------------

    def _session_for(self, site_id: str, connector_id: str, states: set[str]) -> tuple[Any, str]:
        with self._tx() as conn:
            row = self._locked(conn, site_id, connector_id)
            if row["status"] not in states:
                raise RouterConnectorError(409, "connector_not_ready", "complete sign-in first")
            return row, self._open(row)

    def _reauthorize(self, row: Any, actor: str, code: str) -> None:
        with self._tx() as conn:
            current = self._locked(conn, row["site_id"], row["connector_id"])
            if current["session_generation"] != row["session_generation"] or current["status"] == "disconnected":
                return
            conn.execute(text("""
                UPDATE router_connectors SET status = 'reauthorization_required', session_sealed = NULL,
                    session_generation = NULL, next_sync_at = NULL, last_error_code = :e, updated_at = :now
                WHERE connector_id = :c"""), dict(c=row["connector_id"], e=code, now=self._clock()))
            self._event(conn, current, "reauthorization_required", actor, code)

    def networks(self, *, site_id: str, connector_id: str, actor: str) -> list[dict[str, str]]:
        return self._networks(site_id=site_id, connector_id=connector_id, actor=actor)[0]

    def _networks(self, *, site_id: str, connector_id: str, actor: str) -> tuple[list[dict[str, str]], str]:
        row, session = self._session_for(site_id, connector_id, {"network_selection", "active"})
        provider = self._provider(row["provider"])
        try:
            found = _guarded(lambda: provider.list_networks(session))
        except framework.ProviderError as exc:
            if exc.reauthorize:
                self._reauthorize(row, actor, exc.code)
            raise self._provider_failure(exc) from None
        result = []
        for network in (found if type(found) is list else [])[:framework.MAX_NETWORKS]:
            ref = getattr(network, "network_ref", None)
            if type(ref) is str and framework.NETWORK_REF.fullmatch(ref):
                result.append({"network_ref": ref,
                               "name": framework._label(getattr(network, "name", None)) or "Unnamed network"})
        return result, row["session_generation"]

    def select_network(self, *, site_id: str, connector_id: str, network_ref: Any, actor: str) -> dict[str, Any]:
        if type(network_ref) is not str or not framework.NETWORK_REF.fullmatch(network_ref):
            raise RouterConnectorError(400, "invalid_network", "select one of the listed networks")
        listed, generation = self._networks(site_id=site_id, connector_id=connector_id, actor=actor)
        available = {n["network_ref"]: n["name"] for n in listed}
        if network_ref not in available:
            raise RouterConnectorError(404, "network_not_found", "that network is not available to this account")
        with self._tx() as conn:
            row = self._locked(conn, site_id, connector_id)
            if row["status"] not in {"network_selection", "active"} or row["session_generation"] != generation:
                raise RouterConnectorError(409, "connector_changed", "this connector changed; reload")
            conn.execute(text("""
                UPDATE router_connectors SET status = 'active', network_ref = :n, network_name = :name,
                    next_sync_at = :now, consecutive_failures = 0, last_error_code = NULL, updated_at = :now
                WHERE connector_id = :c"""), dict(c=connector_id, n=network_ref, name=available[network_ref],
                                                   now=self._clock()))
            self._event(conn, row, "network_selected", actor)
            return _public(self._locked(conn, site_id, connector_id))

    # --- disconnect ---------------------------------------------------------------------------------------

    def disconnect(self, *, site_id: str, connector_id: str, actor: str) -> dict[str, Any]:
        with self._tx() as conn:
            row = self._locked(conn, site_id, connector_id)
            session = None
            if row["session_sealed"] is not None:
                try:
                    session = self._open(row)
                except RouterConnectorError:
                    session = None
            conn.execute(text("""
                UPDATE router_connectors SET status = 'disconnected', session_sealed = NULL, session_generation = NULL,
                    challenge_expires_at = NULL, next_sync_at = NULL, updated_at = :now
                WHERE connector_id = :c"""), dict(c=connector_id, now=self._clock()))
            self._event(conn, row, "disconnected", actor)
            result = _public(self._locked(conn, site_id, connector_id))
        if session is not None:
            try:
                self._provider(row["provider"]).sign_out(session)
            except Exception:
                pass  # The local session is already erased; a provider-side sign-out is best effort.
        return result

    # --- collection ---------------------------------------------------------------------------------------

    def _claim(self, conn: Any, *, site_id: str, connector_id: str, manual: bool) -> Any:
        now = self._clock()
        row = conn.execute(text(f"""
            UPDATE router_connectors SET last_attempt_at = :now, collecting_until = :until, updated_at = :now
            WHERE connector_id = :c AND site_id = :s AND status = 'active'
              AND (last_attempt_at IS NULL OR last_attempt_at <= :spacing)
              AND (collecting_until IS NULL OR collecting_until <= :now)
              {'' if manual else 'AND next_sync_at IS NOT NULL AND next_sync_at <= :now'}
            RETURNING {_COLUMNS}"""), dict(c=connector_id, s=site_id, now=now, until=now + STALE_CLAIM,
                                         spacing=now - MIN_ATTEMPT_SPACING)).mappings().one_or_none()
        return row

    def _collect_claimed(self, row: Any, *, actor: str) -> dict[str, Any]:
        """Collect under a claim and always release it; a claim left by a stopped process expires (STALE_CLAIM)."""

        try:
            return self._collect(row, actor=actor)
        finally:
            try:
                with self._tx() as conn:
                    conn.execute(text("UPDATE router_connectors SET collecting_until = NULL "
                                      "WHERE connector_id = :c AND last_attempt_at = :claimed"),
                                 dict(c=row["connector_id"], claimed=row["last_attempt_at"]))
            except Exception as exc:  # The claim expires on its own; never mask the collection's own outcome.
                import logging

                logging.getLogger(__name__).warning("router connector claim release failed: %s", type(exc).__name__)

    def sync_now(self, *, site_id: str, connector_id: str, actor: str) -> dict[str, Any]:
        with self._tx() as conn:
            row = self._locked(conn, site_id, connector_id)
            if row["status"] != "active":
                raise RouterConnectorError(409, "connector_not_active", "select a network before synchronizing")
            claimed = self._claim(conn, site_id=site_id, connector_id=connector_id, manual=True)
            if claimed is None:
                raise RouterConnectorError(429, "sync_too_soon",
                                           "a synchronization is running or ran within the last minute")
            self._event(conn, row, "sync_requested", actor)
        return self._collect_claimed(claimed, actor=actor)

    def run_due(self, *, limit: int = 4) -> int:
        """Collect every due connector once (scheduler entry point). Returns the number attempted.

        Without a usable sealing key nothing is claimed or changed: sessions are kept for when the key returns."""

        try:
            self._sealer()
        except RouterConnectorError:
            return 0
        with self._tx() as conn:
            due = conn.execute(text("""
                SELECT connector_id, site_id FROM router_connectors
                WHERE status = 'active' AND next_sync_at IS NOT NULL AND next_sync_at <= :now
                ORDER BY next_sync_at LIMIT :limit"""), dict(now=self._clock(), limit=limit)).mappings().all()
        attempted = 0
        for item in due:
            with self._tx() as conn:
                claimed = self._claim(conn, site_id=item["site_id"], connector_id=item["connector_id"], manual=False)
            if claimed is None:
                continue
            attempted += 1
            try:
                self._collect_claimed(claimed, actor="router-connector-scheduler")
            except RouterConnectorError:
                pass  # Recorded on the connector by _collect.
        return attempted

    def _failure(self, row: Any, code: str) -> None:
        with self._tx() as conn:
            current = self._locked(conn, row["site_id"], row["connector_id"])
            if current["session_generation"] != row["session_generation"] or current["status"] != "active":
                return
            failures = current["consecutive_failures"] + 1
            delay = min(timedelta(seconds=current["sync_interval_seconds"]) * (2 ** min(failures - 1, 8)), MAX_BACKOFF)
            conn.execute(text("""
                UPDATE router_connectors SET consecutive_failures = :f, last_error_code = :e, next_sync_at = :next,
                    updated_at = :now WHERE connector_id = :c"""),
                         dict(c=row["connector_id"], f=failures, e=code, next=self._clock() + delay, now=self._clock()))
            self._event(conn, current, "sync_failed", "router-connector-scheduler", code)

    def _collect(self, row: Any, *, actor: str) -> dict[str, Any]:
        try:
            session = self._open(row)
        except RouterConnectorError as exc:
            # Only a sealed value that fails authentication under the configured key ends the session. A missing
            # key is a deployment fault: nothing is erased, and collection resumes once the key is back.
            if exc.code == "session_unreadable":
                self._reauthorize(row, actor, "session_unreadable")
            raise
        try:
            provider = self._registry_factory().get(row["provider"])
            raw = _guarded(lambda: provider.collect(session, row["network_ref"]))
            snapshot = framework.validate_snapshot(raw, network_ref=row["network_ref"])
        except framework.ProviderError as exc:
            if exc.reauthorize:
                self._reauthorize(row, actor, exc.code)
            else:
                self._failure(row, exc.code)
            raise self._provider_failure(exc) from None
        except Exception:
            self._failure(row, "provider_error")
            raise RouterConnectorError(502, "provider_error", "the provider returned an unexpected response") from None
        collected_at = self._clock()
        snapshot_id = f"rsn_{secrets.token_hex(16)}"
        envelope = router_envelope(row=row, snapshot=snapshot, snapshot_id=snapshot_id, collected_at=collected_at)
        collection_id = None
        if envelope is not None:
            try:
                acknowledgement = (self._ingest or _default_ingest)(envelope)
                collection_id = acknowledgement.canonical_collection_id
            except Exception as exc:
                from .canonical_ingestion import CanonicalAuthorizationRejected

                if isinstance(exc, CanonicalAuthorizationRejected):
                    raise RouterConnectorError(409, "connector_changed", "this connector changed during collection") from None
                self._failure(row, "ingestion_failed")
                raise RouterConnectorError(503, "ingestion_failed", "collected inventory could not be stored") from None
        digest = hashlib.sha256(json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        with self._tx() as conn:
            current = self._locked(conn, row["site_id"], row["connector_id"])
            if (current["session_generation"] != row["session_generation"] or current["status"] != "active"
                    or current["network_ref"] != row["network_ref"]):
                raise RouterConnectorError(409, "connector_changed", "this connector changed during collection")
            conn.execute(text("""
                INSERT INTO router_connector_snapshots (snapshot_id, connector_id, site_id, collected_at,
                    snapshot_sha256, device_count, node_count, canonical_collection_id, snapshot)
                VALUES (:id, :c, :s, :at, :sha, :d, :n, :col, CAST(:snap AS JSONB))"""),
                         dict(id=snapshot_id, c=row["connector_id"], s=row["site_id"], at=collected_at, sha=digest,
                              d=len(snapshot["devices"]), n=len(snapshot["nodes"]), col=collection_id,
                              snap=json.dumps(snapshot, sort_keys=True)))
            conn.execute(text("""
                DELETE FROM router_connector_snapshots WHERE connector_id = :c AND snapshot_id NOT IN (
                    SELECT snapshot_id FROM router_connector_snapshots WHERE connector_id = :c
                    ORDER BY collected_at DESC LIMIT :keep)"""), dict(c=row["connector_id"], keep=SNAPSHOTS_RETAINED))
            conn.execute(text("""
                UPDATE router_connectors SET last_success_at = :at, consecutive_failures = 0, last_error_code = NULL,
                    device_count = :d, node_count = :n, next_sync_at = :next, updated_at = :at
                WHERE connector_id = :c"""),
                         dict(c=row["connector_id"], at=collected_at, d=len(snapshot["devices"]),
                              n=len(snapshot["nodes"]),
                              next=collected_at + timedelta(seconds=current["sync_interval_seconds"])))
            self._event(conn, current, "sync_succeeded", actor)
            return _public(self._locked(conn, row["site_id"], row["connector_id"]))


def _default_ingest(envelope: Any) -> Any:
    from .canonical_ingestion import ingest

    return ingest(envelope)


def _asset_id(mac: str) -> str:
    # Matches the passive sensor's stable identifier for an untagged interface, so router and sensor evidence for
    # one interface converge on one asset instead of creating a duplicate.
    return "mac-" + mac.replace(":", "")


def router_envelope(*, row: Any, snapshot: dict[str, Any], snapshot_id: str, collected_at: datetime) -> Any:
    """Map a validated snapshot to canonical inventory. Only records with a unicast MAC become assets; everything
    else stays in the connector snapshot. Each fact is router-reported evidence, never a direct observation."""

    from .canonical_ingestion import CANONICAL_SCHEMA_VERSION, _asset_from_mapping, _digest, _envelope  # noqa: F401

    provenance = {"provider": row["provider"], "connector_id": row["connector_id"],
                  "network_ref": row["network_ref"], "snapshot_id": snapshot_id}
    assets: list[dict[str, Any]] = []
    seen: set[str] = set()

    def evidence(kind: str, value: Any) -> dict[str, Any] | None:
        if value is None:
            return None
        return {"protocol": "router-connector", "kind": kind,
                "value": str(value).lower() if isinstance(value, bool) else str(value), "confidence": 0.6}

    for node in snapshot["nodes"]:
        if not node["mac"] or node["mac"] in seen:
            continue
        seen.add(node["mac"])
        items = [evidence("router-node-online", node["online"]), evidence("router-node-gateway", node["gateway"]),
                 evidence("router-node-firmware", node["firmware"]), evidence("router-node-model", node["model"]),
                 evidence("router-node-wired-backhaul", node["wired_backhaul"])]
        assets.append({"asset_id": _asset_id(node["mac"]), "mac": node["mac"], "primary_ip": node["ip"],
                       "category": "network-infrastructure", "evidence": [e for e in items if e],
                       "router_role": "mesh-node", "router_node": node, "router_provenance": provenance})
    for device in snapshot["devices"]:
        if not device["mac"] or device["mac"] in seen:
            continue
        seen.add(device["mac"])
        items = [evidence("router-online", device["online"]), evidence("router-connection-type", device["connection_type"]),
                 evidence("router-guest-network", device["guest"]), evidence("router-device-type", device["device_type"]),
                 evidence("router-manufacturer", device["manufacturer"]), evidence("router-hostname", device["hostname"]),
                 evidence("router-node-location", device["node_location"])]
        assets.append({"asset_id": _asset_id(device["mac"]), "mac": device["mac"], "primary_ip": device["ip"],
                       "hostname": device["hostname"], "evidence": [e for e in items if e],
                       "router_role": "client", "router_device": device, "router_provenance": provenance})
    if not assets:
        return None
    limitations = ["router-reported inventory is provider-reported and unvalidated"]
    if len(assets) > 1000:
        limitations.append(f"{len(assets) - 1000} router-reported records beyond the 1000-asset collection bound "
                           "are kept only in the connector snapshot")
    assets = assets[:1000]
    canonical = [_asset_from_mapping(item, index=index) for index, item in enumerate(assets)]
    return _envelope(
        route_name="router-connectors.sync",
        site_id=row["site_id"],
        source_identity=row["connector_id"],
        source_type="router-connector",
        adapter_type="router-connector",
        authentication_class="bound-credential",
        source_authority="authenticated-router-connector",
        trust_rank=70,
        compatibility_status="canonical",
        observed_at=collected_at,
        ingested_at=collected_at,
        inventory_mode="partial",
        idempotency_key=snapshot_id,
        payload_digest=_digest({"assets": assets}),
        original_identifier=snapshot_id,
        assets=canonical,
        limitations=tuple(limitations),
        provenance={key: str(value) for key, value in provenance.items()},
        credential_id=row["session_generation"],
        bound_identity_id=row["connector_id"],
    )
