"""Sealing for router connector provider session material.

Provider session tokens are the only secret a router connector keeps. They are sealed with AES-256-GCM under a key
that lives outside the database (a deployment secret file), and the associated data binds each sealed value to its
exact connector, site, provider and session generation, so a sealed value copied to another row cannot be opened.
Verification codes and account identifiers are never sealed or stored: they pass through memory only.

Without a configured key the connector feature fails closed (``SealingUnavailable``); nothing falls back to
plaintext.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_FILE_ENV = "OPENASSETWATCH_ROUTER_CONNECTOR_KEY_FILE"
DEFAULT_KEY_FILE = "/run/secrets/router_connector_key"
_VERSION = b"\x01"
_NONCE_BYTES = 12
MAX_SECRET_BYTES = 4096


class SealingUnavailable(Exception):
    """The deployment has no usable connector sealing key."""


class SealedValueInvalid(Exception):
    """A sealed value is malformed, tampered with or bound to a different record."""


def _associated_data(*, connector_id: str, site_id: str, provider: str, generation: str) -> bytes:
    return "\x00".join(("oaw.router-connector.session.v1", connector_id, site_id, provider, generation)).encode()


class SessionSealer:
    def __init__(self, key: bytes) -> None:
        if not isinstance(key, bytes) or len(key) != 32:
            raise SealingUnavailable("router connector key must be 32 bytes")
        self._aead = AESGCM(key)

    def __repr__(self) -> str:
        return "SessionSealer(key_hidden)"

    def seal(self, secret: str, *, connector_id: str, site_id: str, provider: str, generation: str) -> bytes:
        raw = secret.encode("utf-8")
        if not 1 <= len(raw) <= MAX_SECRET_BYTES:
            raise SealedValueInvalid("session material size is outside bounds")
        nonce = secrets.token_bytes(_NONCE_BYTES)
        aad = _associated_data(connector_id=connector_id, site_id=site_id, provider=provider, generation=generation)
        return _VERSION + nonce + self._aead.encrypt(nonce, raw, aad)

    def open(self, sealed: bytes, *, connector_id: str, site_id: str, provider: str, generation: str) -> str:
        if not isinstance(sealed, (bytes, bytearray, memoryview)):
            raise SealedValueInvalid("sealed session is not bytes")
        sealed = bytes(sealed)
        if len(sealed) < 1 + _NONCE_BYTES + 17 or sealed[:1] != _VERSION:
            raise SealedValueInvalid("sealed session format is not recognized")
        aad = _associated_data(connector_id=connector_id, site_id=site_id, provider=provider, generation=generation)
        try:
            raw = self._aead.decrypt(sealed[1:1 + _NONCE_BYTES], sealed[1 + _NONCE_BYTES:], aad)
        except Exception:
            raise SealedValueInvalid("sealed session failed authentication") from None
        return raw.decode("utf-8")


def load_sealer() -> SessionSealer:
    """Read the deployment key. The file must hold 32 random bytes, hex-encoded (64 characters)."""

    path = Path(os.environ.get(KEY_FILE_ENV) or DEFAULT_KEY_FILE)
    try:
        text = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        raise SealingUnavailable("router connector key is not configured") from None
    if len(text) != 64:
        raise SealingUnavailable("router connector key must be 64 hexadecimal characters")
    try:
        key = bytes.fromhex(text)
    except ValueError:
        raise SealingUnavailable("router connector key must be hexadecimal") from None
    return SessionSealer(key)
