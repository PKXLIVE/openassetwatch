"""Opt-in offline reconciliation of independently staged NVD evidence.

Call after local inventory reconciliation or signed revision selection. No
scheduler or production feed is enabled. History is evidence, never authority.
"""
import hashlib
import json
import os
import re
from datetime import datetime, timezone

from .nvd_snapshot import _PREFIX, supplement
from .nvd_sync import _verify


def _event(row, result, sequence, digest):
    evidence = {k: row.get(k) for k in (
        "site_id", "asset_id", "match_id", "component_id", "component_source_snapshot_id",
        "component_normalized_version", "component_freshness", "component_active",
        "advisory_id", "advisory_checksum", "advisory_evidence_state", "match_status",
    )}
    evidence["identity_digest"] = hashlib.sha256(json.dumps(
        row.get("component_identity"), sort_keys=True, ensure_ascii=True).encode()).hexdigest()
    evidence.update(sequence=sequence, manifest=digest,
                    result={k: v for k, v in result.items() if k != "as_of"})
    return json.dumps(evidence, sort_keys=True, allow_nan=False, default=datetime.isoformat)


class _BoundRead:
    def __init__(self, store, connection, row):
        self.store, self.connection, self.row = store, connection, row

    def applicability_snapshot(self, *, site_id, asset_id, component_id, match_id, authorized_sites):
        if site_id not in authorized_sites or (site_id, asset_id, component_id, match_id) != tuple(
                self.row[k] for k in ("site_id", "asset_id", "component_id", "match_id")):
            raise PermissionError("scope drift")
        rows = self.store.components_for_matching(site_id=site_id, asset_id=asset_id,
                                                  component_id=component_id, limit=2, snapshot=self.connection)
        return {"total": 1, "items": [self.row]}, rows[0] if len(rows) == 1 else None


def reassess(state, *, site, authorized_sites):
    """Poll one authorized site. Persist only transitions, atomically, at most 200 matches."""
    if not isinstance(authorized_sites, tuple) or not site or site not in authorized_sites or os.getenv(_PREFIX+"SITE") != site:
        raise PermissionError("site denied")
    from sqlalchemy import text
    from .vulnerability_store import SqlVulnerabilityStore

    root = state / hashlib.sha256(site.encode()).hexdigest()
    if not state.is_absolute() or root.resolve() != root:
        raise ValueError("invalid stage")
    lock = root / ".writer"
    lock.mkdir(mode=0o700)
    try:
        selected = max(p for p in root.iterdir() if p != lock)
        env = {k: v for k, v in os.environ.items() if k.startswith(_PREFIX)}
        seq, digest = env[_PREFIX+"SEQUENCE"], env[_PREFIX+"MANIFEST_SHA256"]
        if (str(selected) != env[_PREFIX+"DIRECTORY"] or selected.resolve() != selected
                or selected.name != f"{int(seq):020d}-{digest}" or not 0 < int(seq) < 2**64):
            raise ValueError("not latest staged snapshot")
        now = datetime.now(timezone.utc)
        as_of, _ = _verify(selected, bytes.fromhex(env[_PREFIX+"PUBLIC_KEY"]), int(seq), digest, now)
        store = SqlVulnerabilityStore()
        if (os.getenv("OPENASSETWATCH_OPERATOR_ACCESS_POSTGRES_TEST") != "1"
                or not re.fullmatch(r"openassetwatch_operator_test_[0-9a-f]{16}", store._engine().url.database or "")):
            raise PermissionError("disposable operator test database only")
        store.ensure_schema()
        written = 0
        with store._engine().execution_options(isolation_level="SERIALIZABLE").begin() as conn:
            previous = conn.execute(text("""
                SELECT source_sequence, source_digest, source_as_of, assessed_at
                FROM nvd_supplemental_history WHERE site_id=:site ORDER BY event_id DESC LIMIT 1
            """), {"site": site}).mappings().first()
            if previous and (previous["assessed_at"] > now or previous["source_as_of"] > as_of
                             or int(previous["source_sequence"]) > int(seq)
                             or (previous["source_sequence"] == seq and previous["source_digest"] != digest)):
                raise ValueError("source regression")
            page = store.list_matches(site_id=site, authorized_sites=(site,), limit=200, connection=conn)
            if page["total"] != len(page["items"]):
                raise ValueError("site exceeds bounded reconciliation capacity")
            for row in page["items"]:
                result = supplement(_BoundRead(store, conn, row), site, row, now)
                if (not result or row["site_id"] != site or result.get("revision", "sha256:"+digest) != "sha256:"+digest):
                    raise ValueError("binding changed")
                payload = _event(row, result, seq, digest)
                params = dict(site=site, asset=row["asset_id"], component=row["component_id"],
                              match=row["match_id"], sequence=seq, digest=digest, source=as_of, now=now,
                              key=hashlib.sha256(payload.encode()).hexdigest(), payload=payload,
                              status=result["configuration"])
                written += conn.execute(text("""
                    INSERT INTO nvd_supplemental_history
                      (site_id, match_id, asset_id, component_id, source_sequence, source_digest,
                       source_as_of, assessed_at, evidence_digest, configuration, evidence_json)
                    SELECT :site, :match, :asset, :component, :sequence, :digest,
                           :source, :now, :key, :status, CAST(:payload AS JSONB)
                    WHERE :key IS DISTINCT FROM (
                        SELECT evidence_digest FROM nvd_supplemental_history
                        WHERE site_id=:site AND match_id=:match ORDER BY event_id DESC LIMIT 1)
                """), params).rowcount
            if env != {k: v for k, v in os.environ.items() if k.startswith(_PREFIX)}:
                raise ValueError("pin drift")
        return written
    finally:
        lock.rmdir()
