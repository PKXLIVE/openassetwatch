"""Read-only recovery of a previously committed, authenticated inventory receipt."""
from datetime import datetime, timedelta, timezone
import unittest
from unittest.mock import patch

from tests import test_operator_access_postgres as operators


@unittest.skipUnless(operators.ENABLED, "isolated PostgreSQL only")
class ReceiptTests(unittest.TestCase):
    def test_own_complete_batch_only(self):
        pg = operators.OperatorAccessPostgresTests()
        self.addCleanup(pg.doCleanups)
        pg.setUp()
        self.addCleanup(pg.tearDown)
        client = pg.browser()
        token = pg.issue_agent_credential("site-a", platform="windows")
        other = pg.issue_agent_credential("site-b", platform="windows")
        with patch.object(pg, "issue_agent_credential", return_value=token):
            pg.ingest_windows_software("site-a", datetime.now(timezone.utc)-timedelta(minutes=1),
                                       {"host-win-a": (pg.GIT_PUBLISHER, "2.49.0")})
        ctx = pg.windows_agent_context
        batches = "SELECT * FROM endpoint_agent_inventory_batches ORDER BY storage_id"
        collections = "SELECT * FROM canonical_inventory_collections ORDER BY canonical_collection_id"
        original = pg.rows(batches)
        events = pg.rows(collections)
        self.assertEqual(len(original), 1)
        row = original[0]
        payload = dict(agent_id=ctx.agent_id, site_id=ctx.site_id, deployment_id=ctx.deployment_id,
                       agent_type=ctx.agent_type, inventory_batch_id=row["inventory_batch_id"],
                       payload_sha256=row["payload_sha256"])

        def read(credential, **changes):
            return client.call("POST", "/agents/inventory/receipt", {**payload, **changes},
                               headers={"X-OpenAssetWatch-Agent-Credential": credential} if credential else {})

        for credential in (None, other):
            self.assertEqual(read(credential).status, 401)
        self.assertEqual(read(token, site_id="site-b").status, 401)
        self.assertEqual(read(token, deployment_id="wrong-deployment").status, 401)
        self.assertEqual(read(token, payload_sha256="bad").status, 422)
        self.assertEqual(read(token, extra="unexpected").status, 422)
        absent = read(token, inventory_batch_id="absent-batch")
        mismatch = read(token, payload_sha256="0"*64)
        self.assertEqual((absent.status, mismatch.status), (404, 404))
        self.assertEqual(absent.body, mismatch.body)
        for _ in range(2):
            result = read(token)
            self.assertEqual(result.status, 200)
            self.assertIn("no-store", result.header("Cache-Control"))
            self.assertEqual(result.body["status"], "duplicate")
            for field in ("agent_id", "site_id", "credential_id", "storage_id", "collection_id", "inventory_batch_id"):
                self.assertEqual(result.body[field], row[field])
            self.assertEqual(result.body["canonical_collection_id"], events[0]["canonical_collection_id"])
            self.assertNotIn("payload_sha256", result.body)
        self.assertEqual(original, pg.rows(batches))
        self.assertEqual(events, pg.rows(collections))
        from app.endpoint_agent_identity import revoke_agent_credential
        revoke_agent_credential(ctx.agent_id, ctx.credential_id, actor="isolated-review")
        self.assertEqual(read(token).status, 401)
        self.assertEqual(original, pg.rows(batches))
        self.assertEqual(events, pg.rows(collections))

    def test_collector_payload_digest(self):
        import json
        from pathlib import Path
        from app.canonical_ingestion import _digest
        from app.endpoint_agent_contracts import EndpointInventoryRequest

        vector = json.loads(Path(__file__).with_name("collector_receipt_vector.json").read_bytes())
        observed = datetime.fromisoformat(vector["payload"]["observed_at"].replace("Z", "+00:00"))

        class AtObservation(datetime):
            @classmethod
            def now(cls, tz=None):
                return observed.astimezone(tz)

        with patch("app.endpoint_agent_contracts.datetime", AtObservation):
            payload = EndpointInventoryRequest.model_validate(vector["payload"])
        self.assertEqual(payload.inventory_mode, "complete")
        self.assertEqual(_digest(payload.model_dump(mode="json", exclude_none=True)), vector["digest"])
