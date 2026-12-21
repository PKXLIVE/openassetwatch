"""Operator access rules that need no database.

Passwords, session and CSRF tokens, the login challenge, trusted origins and
role permissions for operator accounts. Persistence is in
``operator_access_store`` and the routes are in ``operator_access_api``.

Secrets never leave this process in recoverable form: passwords are stored as
scrypt hashes, session tokens as SHA-256 digests, and the CSRF token is
derived from the session token, so a copy of the database reveals neither a
usable session cookie nor a CSRF token.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import re
import secrets
import threading
import unicodedata
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Iterator

SESSION_COOKIE = "__Host-oaw_session"
LOGIN_COOKIE = "__Host-oaw_login"
CSRF_HEADER = "X-OpenAssetWatch-CSRF"
TRUSTED_ORIGINS_ENV = "OPENASSETWATCH_TRUSTED_ORIGINS"
HASH_CONCURRENCY_ENV = "OPENASSETWATCH_PASSWORD_HASH_CONCURRENCY"

IDLE_TIMEOUT = timedelta(minutes=30)
ABSOLUTE_TIMEOUT = timedelta(hours=8)
RECENT_AUTHENTICATION = timedelta(minutes=5)
LOGIN_CHALLENGE_LIFETIME = timedelta(minutes=10)

MIN_PASSWORD_CHARACTERS = 12
MAX_PASSWORD_CHARACTERS = 256
# Bounds the request field before the policy check; a composed password of up
# to 256 characters can be longer when decomposed.
MAX_PASSWORD_INPUT = 1024

# scrypt cost. New hashes use N=2^15, r=8, p=3: 32 MiB of memory per hash,
# with three sequential passes. Checkpoint 1 first stored N=2^15, r=8, p=1;
# those hashes still verify and are rehashed at the current cost on the next
# successful login. Verification computes only these two costs, so a damaged
# stored hash cannot demand more memory or time.
_SCRYPT_N = 1 << 15
_SCRYPT_R = 8
_SCRYPT_P = 3
_SCRYPT_PARAMS = f"n={_SCRYPT_N},r={_SCRYPT_R},p={_SCRYPT_P}"
_SCRYPT_COSTS = {
    _SCRYPT_PARAMS: (_SCRYPT_N, _SCRYPT_R, _SCRYPT_P),
    "n=32768,r=8,p=1": (1 << 15, 8, 1),
}
_SCRYPT_MAXMEM = 64 << 20
_SCRYPT_LENGTH = 32
_SALT_BYTES = 16

_USERNAME = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_ORIGIN = re.compile(r"^https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?$")

SITE_ROLES = ("viewer", "responder", "reviewer")
_VIEWER = (
    "inventory.read", "findings.read", "decisions.read", "exposure.read", "scope.read",
    "importance.read", "work.read", "verification.read", "metrics.read",
)
_RESPONDER = _VIEWER + ("work.update", "findings.acknowledge", "advisor.query")
# ``ownership.manage`` records who is accountable for an asset. It sits with the other site-record managers and
# grants nothing: access is decided only by site grants and these role permissions, never by ownership.
_REVIEWER = _RESPONDER + ("findings.suppress", "scope.manage", "exposure.manage", "importance.manage",
                          "ownership.manage")
_ADMINISTRATOR = _REVIEWER + (
    "operators.manage", "sites.manage", "identity.manage", "catalog.manage",
    "policies.manage", "ingestion.manage", "audit.read",
)
_ROLE_PERMISSIONS = {"viewer": _VIEWER, "responder": _RESPONDER, "reviewer": _REVIEWER}


class OperatorAccessError(Exception):
    """A refusal returned to the caller as ``{detail, code}``."""

    def __init__(self, status: int, code: str | None, detail: str, *, retry_after: int | None = None) -> None:
        super().__init__(detail)
        self.status = status
        self.code = code
        self.detail = detail
        self.retry_after = retry_after


class PasswordPolicyError(OperatorAccessError):
    def __init__(self) -> None:
        super().__init__(
            400, "password_policy",
            f"password must be {MIN_PASSWORD_CHARACTERS} to {MAX_PASSWORD_CHARACTERS} characters",
        )


def session_current(idle_expires_at: datetime, expires_at: datetime, now: datetime) -> bool:
    """Whether a session is inside both its idle and its absolute expiry at ``now``.

    Each expiry is the first instant at which the session is no longer valid.
    """

    return idle_expires_at > now and expires_at > now


def _compose(password: str) -> str:
    return unicodedata.normalize("NFC", password)


def check_password_policy(password: object) -> str:
    """Return the composed password, or raise ``PasswordPolicyError``."""

    if not isinstance(password, str) or len(password) > MAX_PASSWORD_INPUT:
        raise PasswordPolicyError()
    composed = _compose(password)
    if not MIN_PASSWORD_CHARACTERS <= len(composed) <= MAX_PASSWORD_CHARACTERS:
        raise PasswordPolicyError()
    return composed


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _unb64(value: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _scrypt(password: str, salt: bytes, params: str = _SCRYPT_PARAMS) -> bytes:
    n, r, p = _SCRYPT_COSTS[params]
    return hashlib.scrypt(
        _compose(password).encode("utf-8"), salt=salt, n=n, r=r, p=p, maxmem=_SCRYPT_MAXMEM, dklen=_SCRYPT_LENGTH,
    )


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(_SALT_BYTES)
    return "$".join(("scrypt", "v1", _SCRYPT_PARAMS, _b64(salt), _b64(_scrypt(password, salt))))


def verify_password(password: object, encoded: object) -> bool:
    """Whether the password matches the stored hash. Damaged hashes never match."""

    if not isinstance(password, str) or not isinstance(encoded, str) or len(password) > MAX_PASSWORD_INPUT:
        return False
    if len(_compose(password)) > MAX_PASSWORD_CHARACTERS:
        return False
    parts = encoded.split("$")
    if len(parts) != 5 or parts[:2] != ["scrypt", "v1"] or parts[2] not in _SCRYPT_COSTS:
        return False
    try:
        salt, expected = _unb64(parts[3]), _unb64(parts[4])
    except (ValueError, binascii.Error):
        return False
    if len(salt) != _SALT_BYTES or len(expected) != _SCRYPT_LENGTH:
        return False
    return hmac.compare_digest(_scrypt(password, salt, parts[2]), expected)


def needs_rehash(encoded: str) -> bool:
    """Whether a stored hash that verified was made at an earlier cost."""

    parts = encoded.split("$")
    return len(parts) == 5 and parts[2] != _SCRYPT_PARAMS


_unknown_hash: str | None = None
_unknown_hash_lock = threading.Lock()


def unknown_account_hash() -> str:
    """A hash no password matches, verified for unknown usernames so they cost the same time."""

    global _unknown_hash
    with _unknown_hash_lock:
        if _unknown_hash is None:
            # The verifier recomputes the full scrypt cost; this salt and digest
            # come from no password.
            _unknown_hash = "$".join(("scrypt", "v1", _SCRYPT_PARAMS, _b64(secrets.token_bytes(_SALT_BYTES)),
                                      _b64(secrets.token_bytes(_SCRYPT_LENGTH))))
        return _unknown_hash


def normalize_username(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    candidate = value.strip().lower()
    return candidate if _USERNAME.fullmatch(candidate) else None


def clean_text(value: object, *, field: str, maximum: int) -> str:
    """Trimmed, non-empty, bounded text without control characters."""

    if isinstance(value, str):
        candidate = value.strip()
        if 0 < len(candidate) <= maximum and not any(unicodedata.category(char) == "Cc" for char in candidate):
            return candidate
    raise OperatorAccessError(400, None, f"{field} must be 1 to {maximum} printable characters")


def new_operator_id() -> str:
    return "opr_" + secrets.token_hex(16)


def new_session_id() -> str:
    return "ses_" + secrets.token_hex(16)


def new_session_token() -> str:
    return secrets.token_urlsafe(32)


def new_csrf_nonce() -> str:
    return secrets.token_hex(32)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def csrf_token(session_token: str, nonce: str) -> str:
    """The CSRF token for a session: derived, so the database never stores it."""

    return hmac.new(session_token.encode("utf-8"), f"oaw-csrf-v1|{nonce}".encode("ascii"), hashlib.sha256).hexdigest()


def csrf_matches(session_token: str, nonce: str, provided: object) -> bool:
    if not isinstance(provided, str) or not _HEX64.fullmatch(provided):
        return False
    return hmac.compare_digest(csrf_token(session_token, nonce), provided)


def _challenge_token(nonce: bytes, expires: int) -> str:
    return hmac.new(nonce, f"oaw-login-v1|{expires}".encode("ascii"), hashlib.sha256).hexdigest()


def issue_login_challenge(now: datetime) -> tuple[str, str, datetime]:
    """Return the login cookie value, the matching login token and the expiry.

    Nothing is stored: the token is derived from the random cookie value,
    which script cannot read, and signs the expiry the cookie carries.
    """

    expires_at = (now + LOGIN_CHALLENGE_LIFETIME).replace(microsecond=0)
    expires = int(expires_at.timestamp())
    nonce = secrets.token_bytes(32)
    return f"{_b64(nonce)}.{expires}", _challenge_token(nonce, expires), expires_at


def login_challenge_matches(cookie: object, provided: object, now: datetime) -> bool:
    if not isinstance(cookie, str) or not isinstance(provided, str) or not _HEX64.fullmatch(provided):
        return False
    parts = cookie.split(".")
    if len(parts) != 2 or not parts[1].isdigit() or len(parts[1]) > 12:
        return False
    try:
        nonce = _unb64(parts[0])
    except (ValueError, binascii.Error):
        return False
    expires = int(parts[1])
    if len(nonce) != 32 or now >= datetime.fromtimestamp(expires, timezone.utc):
        return False
    return hmac.compare_digest(_challenge_token(nonce, expires), provided)


def trusted_origins() -> frozenset[str]:
    """Exact origins allowed to send state-changing requests; none when unset."""

    configured = os.getenv(TRUSTED_ORIGINS_ENV, "")
    return frozenset(item.strip() for item in configured.split(",") if _ORIGIN.fullmatch(item.strip()))


def origin_trusted(origin: object) -> bool:
    return isinstance(origin, str) and origin in trusted_origins()


def site_permissions(role: str) -> list[str]:
    return sorted(_ROLE_PERMISSIONS[role])


def global_permissions(administrator: bool) -> list[str]:
    return sorted(_ADMINISTRATOR) if administrator else []


class HashGate:
    """Bounds concurrent password hashing; a full gate refuses instead of queueing."""

    def __init__(self, capacity: int) -> None:
        self._semaphore = threading.BoundedSemaphore(max(1, capacity))

    def try_enter(self) -> bool:
        return self._semaphore.acquire(blocking=False)

    def leave(self) -> None:
        self._semaphore.release()

    @contextmanager
    def slot(self) -> Iterator[None]:
        if not self.try_enter():
            raise OperatorAccessError(429, "authentication_busy", "authentication is busy; retry shortly",
                                      retry_after=1)
        try:
            yield
        finally:
            self.leave()


def _configured_capacity() -> int:
    try:
        return min(16, max(1, int(os.getenv(HASH_CONCURRENCY_ENV, "2"))))
    except ValueError:
        return 2


HASH_GATE = HashGate(_configured_capacity())
