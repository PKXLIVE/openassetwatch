"""Read-only exact-match inventory acknowledgement for a currently bound credential."""
from sqlalchemy import text

from . import database
from .endpoint_agent_contracts import EndpointInventoryResponse, InventoryReceiptRequest
from .endpoint_agent_identity import AgentAuthContext


_RECEIPT = text("""
    SELECT b.inventory_batch_id, b.storage_id, b.collection_id, i.canonical_collection_id,
           b.site_id, b.agent_id, b.credential_id, b.received_at, b.observed_asset_count,
           b.normalized_asset_count, b.component_count, i.evaluation_state AS reevaluation_state,
           i.warning_codes_json AS warnings
    FROM endpoint_agent_inventory_batches b
    JOIN endpoint_agent_credentials c ON c.credential_id=b.credential_id
      AND c.site_id=b.site_id AND c.agent_id=b.agent_id
    JOIN agent_enrollments e ON e.site_id=c.site_id AND e.agent_id=c.agent_id AND e.agent_type=c.agent_type
    JOIN canonical_ingestion_sources s ON s.site_id=b.site_id AND s.source_identity=b.agent_id
      AND s.source_type='endpoint-agent' AND s.adapter_type='endpoint-agent'
      AND s.authentication_class='bound-credential' AND s.source_authority='authenticated-endpoint'
    JOIN canonical_inventory_collections i ON i.site_id=b.site_id AND i.source_id=s.source_id
      AND i.compatibility_collection_id=b.collection_id AND i.idempotency_key=b.inventory_batch_id
      AND i.route_name='/api/v1/agents/inventory' AND i.adapter_type='endpoint-agent'
      AND i.original_identifier=b.inventory_batch_id AND i.payload_sha256=b.payload_sha256
      AND i.observed_at=b.observed_at AND i.ingested_at=b.received_at
      AND i.canonical_asset_count=b.normalized_asset_count AND i.component_count=b.component_count
      AND i.observed_asset_count=b.observed_asset_count
    WHERE c.status='active' AND c.agent_type='endpoint-agent' AND e.identity_status='active'
      AND (c.expires_at IS NULL OR c.expires_at > clock_timestamp())
      AND b.inventory_mode='complete' AND i.inventory_mode='complete'
      AND b.site_id=:site AND b.agent_id=:agent AND b.credential_id=:credential
      AND c.deployment_id=:deployment AND b.inventory_batch_id=:batch AND b.payload_sha256=:digest
    LIMIT 2
""")


def lookup(payload: InventoryReceiptRequest, context: AgentAuthContext) -> EndpointInventoryResponse | None:
    if (context.mode != "bound-agent" or not context.credential_id or
            (context.site_id, context.agent_id, context.deployment_id, context.agent_type) !=
            (payload.site_id, payload.agent_id, payload.deployment_id, payload.agent_type)):
        return None
    params = dict(site=context.site_id, agent=context.agent_id, credential=context.credential_id,
                  deployment=context.deployment_id, batch=payload.inventory_batch_id, digest=payload.payload_sha256)
    with database.get_engine().begin() as connection:
        connection.exec_driver_sql("SET TRANSACTION READ ONLY")
        rows = connection.execute(_RECEIPT, params).mappings().all()
    if len(rows) != 1:
        return None
    return EndpointInventoryResponse(status="duplicate", message="identical inventory delivery already accepted", **rows[0])
