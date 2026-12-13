"""Separate connector credentials. Provisioning is internal and has no public API."""
from datetime import timedelta
import hashlib
import json
import secrets

from sqlalchemy import text

from .connector_contracts import ConnectorReceipt, ConnectorScope
from .sensor_identity import _issue_token, parse_token

PREFIX = "oaw_evidence_v1"


class CredentialRejected(Exception):
    pass


class ReceiptConflict(Exception):
    pass


def issue(connection, scope: ConnectorScope, *, lifetime: timedelta):
    if not timedelta(0) < lifetime <= timedelta(days=30):
        raise ValueError("Invalid credential lifetime")
    material = _issue_token(PREFIX)
    connection.execute(text("""
        INSERT INTO connector_credentials
            (lookup_id, token_digest, site_id, connector_id, tool, issued_at, expires_at)
        VALUES (:lookup, :digest, :site_id, :connector_id, :tool,
                clock_timestamp(), clock_timestamp() + :lifetime)
    """), dict(scope.model_dump(), lookup=material.lookup_id, digest=material.digest, lifetime=lifetime))
    return material


def revoke(connection, scope: ConnectorScope, lookup: str):
    return connection.execute(text("""
        UPDATE connector_credentials SET revoked_at=clock_timestamp()
        WHERE lookup_id=:lookup AND site_id=:site_id AND connector_id=:connector_id
          AND tool=:tool AND revoked_at IS NULL
    """), dict(scope.model_dump(), lookup=lookup)).rowcount == 1


def admit(connection, token: str, receipt: ConnectorReceipt) -> bool:
    parsed = parse_token(token, PREFIX)
    if not parsed:
        raise CredentialRejected()
    lookup, digest = parsed
    scope = dict(receipt.model_dump(include={"site_id", "connector_id", "tool"}), lookup=lookup)
    expected = connection.execute(text("""
        SELECT token_digest FROM connector_credentials WHERE lookup_id=:lookup
          AND site_id=:site_id AND connector_id=:connector_id AND tool=:tool
          AND revoked_at IS NULL AND expires_at > clock_timestamp()
        FOR SHARE
    """), scope).scalar_one_or_none()
    if not secrets.compare_digest(expected or "0"*64, digest) or expected is None:
        raise CredentialRejected()
    encoded = json.dumps(receipt.model_dump(mode="json", exclude_none=True), sort_keys=True, separators=(",", ":"))
    fingerprint = hashlib.sha256(encoded.encode()).hexdigest()
    values = dict(scope, receipt=receipt.receipt_id, payload=encoded, digest=fingerprint,
                  subject=receipt.subject_sha256, observed=receipt.observed_at)
    inserted = connection.execute(text("""
        INSERT INTO connector_evidence
            (lookup_id,site_id,connector_id,tool,receipt_id,subject_sha256,payload_sha256,
             evidence_json,observed_at,received_at)
        VALUES (:lookup,:site_id,:connector_id,:tool,:receipt,:subject,:digest,
                CAST(:payload AS JSONB),:observed,clock_timestamp())
        ON CONFLICT (site_id,connector_id,tool,receipt_id) DO NOTHING RETURNING receipt_id
    """), values).scalar_one_or_none()
    if inserted is not None:
        return True
    existing = connection.execute(text("""
        SELECT payload_sha256 FROM connector_evidence WHERE site_id=:site_id AND
            connector_id=:connector_id AND tool=:tool AND receipt_id=:receipt
    """), values).scalar_one_or_none()
    if existing != fingerprint:
        raise ReceiptConflict()
    return False
