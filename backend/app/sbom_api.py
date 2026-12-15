"""Protected declarations and non-persistent preview. No findings, activations or uploads to third parties."""

from fastapi import APIRouter, HTTPException, Request, Response
from starlette.concurrency import run_in_threadpool

from .operator_access_api import operator_site_admin_post, operator_site_done, operator_site_post, operator_site_reconfirm
from .sbom_service import preview


def build_sbom_router(*, store, approved_imports):
    """Inject a server-side site policy resolving current authorized catalog import IDs."""
    router = APIRouter()

    @router.post("/api/v1/sites/{site_id}/sbom/preview")
    async def inspect(site_id: str, request: Request, response: Response):
        context = await run_in_threadpool(operator_site_post, request, "inventory.read", site_id)
        await run_in_threadpool(operator_site_reconfirm, request, context, "findings.read")
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            raise HTTPException(415, "expected JSON")
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > 2_097_152:
                raise HTTPException(413, "document too large")
            body.extend(chunk)
        allowed = await run_in_threadpool(lambda: frozenset(approved_imports(site_id)))
        try:
            result = await run_in_threadpool(preview, bytes(body), site_id=site_id,
                                             store=store, allowed_imports=allowed)
        except ValueError:
            raise HTTPException(422, "unsupported declaration") from None
        except OverflowError:
            raise HTTPException(413, "preview capacity exceeded") from None
        if allowed != await run_in_threadpool(lambda: frozenset(approved_imports(site_id))):
            raise HTTPException(409, "catalog selection changed")
        for permission in ("inventory.read", "findings.read"):
            await run_in_threadpool(operator_site_reconfirm, request, context, permission)
        await run_in_threadpool(operator_site_done, context)
        response.headers["Cache-Control"] = "private, no-store"
        return result

    base = "/api/v1/sites/{site_id}/sbom/{asset}/{artifact}"

    def operate(site_id, asset, artifact, request, response, context, *, data=None, generation=None):
        import re
        from .sbom_import import normalize_sbom
        from .sbom_store import SnapshotConflict, snapshot

        if not re.fullmatch(r"[a-f0-9]{64}", artifact) or not 1 <= len(asset) <= 160:
            raise HTTPException(400, "invalid subject")
        write = data is not None or generation is not None

        def confirm():
            if write:
                operator_site_reconfirm(request, context, "ingestion.manage")
            for permission in ("inventory.read", "findings.read"):
                operator_site_reconfirm(request, context, permission)

        confirm()
        try:
            graph = normalize_sbom(data, site_id=site_id) if data is not None else None
            selected = snapshot(site_id, asset, artifact, actor=context["operator_id"],
                                payload=data, graph=graph, undo=generation, authorize=confirm)
            if not selected:
                raise HTTPException(404, "declaration subject unavailable")
            version, saved, imported_at = selected
            result = {"generation": version, "imported_at": imported_at, "site_id": site_id,
                      "asset_id": asset, "artifact_sha256": artifact, "evidence_type": "declared-only",
                      "installation_status": "unknown", "applicability": "unknown"}
            if not write:
                allowed = frozenset(approved_imports(site_id))
                result.update(preview(saved, site_id=site_id, store=store, allowed_imports=allowed))
                if allowed != frozenset(approved_imports(site_id)):
                    raise SnapshotConflict
        except SnapshotConflict:
            raise HTTPException(409, "declaration conflict") from None
        except ValueError:
            raise HTTPException(422, "unsupported declaration") from None
        except OverflowError:
            raise HTTPException(413, "declaration capacity exceeded") from None
        confirm()
        operator_site_done(context)
        response.headers["Cache-Control"] = "private, no-store"
        return result

    @router.post(base + "/import")
    async def sbom_import(site_id: str, asset: str, artifact: str, request: Request, response: Response):
        ctx = await run_in_threadpool(operator_site_admin_post, request, "ingestion.manage", site_id)
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            raise HTTPException(415, "expected JSON")
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > 2_097_152:
                raise HTTPException(413, "document too large")
            body.extend(chunk)
        return await run_in_threadpool(operate, site_id, asset, artifact, request, response, ctx, data=bytes(body))

    @router.post(base + "/current")
    def sbom_current(site_id: str, asset: str, artifact: str, request: Request, response: Response):
        ctx = operator_site_post(request, "inventory.read", site_id)
        return operate(site_id, asset, artifact, request, response, ctx)

    @router.post(base + "/rollback/{generation}")
    def sbom_rollback(site_id: str, asset: str, artifact: str, generation: int, request: Request, response: Response):
        ctx = operator_site_admin_post(request, "ingestion.manage", site_id)
        return operate(site_id, asset, artifact, request, response, ctx, generation=generation)

    @router.post("/api/v1/sites/{site_id}/sbom/{asset}/export")
    def export_inventory(site_id: str, asset: str, request: Request, response: Response):
        return report(site_id, asset, request, response)

    @router.post("/api/v1/sites/{site_id}/sbom/export-site")
    def export_site_inventory(site_id: str, request: Request, response: Response):
        return report(site_id, None, request, response)

    def report(site_id: str, asset: str | None, request: Request, response: Response):
        from sqlalchemy import text
        from .database import get_engine
        from .sbom_export import MAX_EXPORT_COMPONENTS, inventory_rows
        from .vulnerability_store import SqlVulnerabilityStore

        ctx = operator_site_post(request, "inventory.read", site_id)
        operator_site_reconfirm(request, ctx, "findings.read")
        if (asset is not None and not 1 <= len(asset) <= 160) or request.query_params:
            raise HTTPException(400, "invalid asset scope")
        store = SqlVulnerabilityStore()
        store.ensure_schema()
        with get_engine().execution_options(isolation_level="REPEATABLE READ").begin() as conn:
            exists = asset is None or conn.execute(text("SELECT 1 FROM control_tower_assets "
                                       "WHERE site_id=:site AND asset_id=:asset"),
                                  dict(site=site_id, asset=asset)).scalar()
            if not exists:
                raise HTTPException(404, "asset unavailable")
            rows = store.components_for_matching(site_id=site_id, asset_id=asset,
                                                 limit=MAX_EXPORT_COMPONENTS + 1, snapshot=conn)
            try:
                components = inventory_rows(rows, site_id, asset)
            except OverflowError:
                raise HTTPException(413, "inventory exceeds export limit") from None
            except ValueError:
                raise HTTPException(409, "inconsistent inventory") from None
        for permission in ("inventory.read", "findings.read"):
            operator_site_reconfirm(request, ctx, permission)
        operator_site_done(ctx)
        response.headers["Cache-Control"] = "private, no-store"
        return dict(site_id=site_id, asset_id=asset, components=components)

    return router



def current_imports(site_id, *, engine, sync_store, pins):
    """Resolve persisted active imports against exact site approval and signed source trust."""
    from .advisory_bundle import BundleVerificationError, verify_bundle
    from .advisory_feed_registry import RegistryError, load_reviewed_feed_registry
    from .sbom_service import approved_ids
    from .source_attempts import active_sources

    if not pins.get(site_id):
        return frozenset()
    registry = load_reviewed_feed_registry()

    def verified(row):
        try:
            source = registry.source(row["source_id"])
            if source.adapter_type != "oaw-catalog-v1":
                return False
            retained = sync_store.active_catalog(source.source_id, include_bytes=True)
            if not retained or retained["catalog_checksum"] != row["catalog_checksum"]:
                return False
            bundle = verify_bundle(
                manifest_bytes=bytes(retained["manifest_bytes"]),
                signature_bytes=bytes(retained["signature_bytes"]),
                payload_bytes=bytes(retained["payload_bytes"]),
                source=source, registry=registry,
            )
            return (bundle.catalog_checksum == row["catalog_checksum"]
                    and bundle.catalog.catalog_version == row["catalog_version"]
                    and bundle.catalog.source.name == row["source"]
                    and bundle.manifest.publisher_key_id == row["publisher_key_id"])
        except (RegistryError, BundleVerificationError):
            return False

    with engine.connect() as connection:
        rows = active_sources(connection)
    return approved_ids(site_id, pins, rows.values(), verified)
