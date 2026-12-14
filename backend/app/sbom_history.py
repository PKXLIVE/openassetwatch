"""Asset-scoped declaration history without payloads or operator identifiers."""
import re

from fastapi import HTTPException, Request, Response
from sqlalchemy import text

from .database import get_engine
from .operator_access_api import operator_site_done, operator_site_post, operator_site_reconfirm


def sbom_history(site_id: str, asset: str, request: Request, response: Response,
                 before_artifact: str | None = None, before_generation: int | None = None):
    ctx = operator_site_post(request, "inventory.read", site_id)
    operator_site_reconfirm(request, ctx, "findings.read")
    if (not 1 <= len(asset) <= 160 or (before_artifact is None) != (before_generation is None)
            or (before_artifact is not None and not re.fullmatch("[a-f0-9]{64}", before_artifact))
            or (before_generation is not None and not 0 < before_generation < 2**63)):
        raise HTTPException(400, "invalid subject or cursor")
    with get_engine().connect() as connection:
        rows = connection.execute(text("""
            SELECT e.artifact AS artifact_sha256, e.generation, e.action, e.recorded_at,
                   e.digest, d.format, CAST(NULLIF(d.revision, 0) AS TEXT) AS revision
            FROM control_tower_assets AS a
            JOIN sbom_events AS e ON a.site_id=e.site_id AND a.asset_key=e.asset_key
            JOIN sbom_declarations AS d ON d.site_id=e.site_id AND d.asset_key=e.asset_key
              AND d.artifact=e.artifact AND d.digest=e.digest
            WHERE a.site_id=:site AND a.asset_id=:asset
              AND (CAST(:artifact AS TEXT) IS NULL OR
                   (e.artifact, e.generation) < (CAST(:artifact AS TEXT), CAST(:generation AS BIGINT)))
            ORDER BY e.artifact DESC, e.generation DESC LIMIT 51
        """), dict(site=site_id, asset=asset, artifact=before_artifact,
                   generation=before_generation)).mappings().all()
    for permission in ("inventory.read", "findings.read"):
        operator_site_reconfirm(request, ctx, permission)
    operator_site_done(ctx)
    response.headers["Cache-Control"] = "private, no-store"
    return dict(site_id=site_id, asset_id=asset, events=[dict(row) for row in rows[:50]], more=len(rows) > 50)
