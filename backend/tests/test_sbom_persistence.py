"""Use the operator suite's disposable DB and real HTTP session machinery."""
import json
import os
import unittest
from pathlib import Path


class FormatTests(unittest.TestCase):
    def test_17_and_revision_limit(self):
        from app.sbom_import import normalize_sbom

        data = json.loads((Path(__file__).parent / "fixtures/sbom230/cyclonedx.json").read_bytes())
        data["specVersion"] = "1.7"
        self.assertEqual(normalize_sbom(json.dumps(data).encode(), site_id="a").format, "CycloneDX-1.7")
        data["version"] = 2**64
        with self.assertRaises(ValueError):
            normalize_sbom(json.dumps(data).encode(), site_id="a")


if os.getenv("OPENASSETWATCH_OPERATOR_ACCESS_POSTGRES_TEST") == "1":
    from sqlalchemy import text
    from sqlalchemy.exc import IntegrityError
    from tests import test_operator_access_postgres as access

    class SbomPostgres(unittest.TestCase):
        tearDown = access.OperatorAccessPostgresTests.tearDown
        _clock = access.OperatorAccessPostgresTests._clock
        browser = access.OperatorAccessPostgresTests.browser
        admin = access.OperatorAccessPostgresTests.admin
        create = access.OperatorAccessPostgresTests.create
        ready_operator = access.OperatorAccessPostgresTests.ready_operator

        def setUp(self):
            # The borrowed fixture declares a laboratory only for its own suite unless
            # asked. This suite imports laboratory content, so it declares the
            # database the fixture has just created for it, and no other.
            access.OperatorAccessPostgresTests.setUp(self, synthetic_recovery=True)

        def test_fixture_declares_only_its_created_database(self):
            from app.advisory_store import laboratory_declared

            with self.database_engine.connect() as c:
                self.assertEqual(c.exec_driver_sql("SELECT current_database()").scalar_one(), self.database_name)
                self.assertTrue(laboratory_declared(c))
            with self.admin_engine.connect() as c:
                self.assertFalse(laboratory_declared(c))

        def test_unmarked_database_refuses_laboratory_import(self):
            """Without the declaration the real direct import fails closed and writes nothing."""
            from app.advisory_store import (LABORATORY_ISOLATED_CODE, DirectImportRefused, SqlAdvisoryStore,
                                            laboratory_declared)

            with self.admin_engine.connect() as c:
                c.exec_driver_sql(f'ALTER DATABASE "{self.database_name}" RESET openassetwatch.isolation')
            count = text("SELECT COUNT(*) FROM advisory_catalog_imports")
            with self.database_engine.connect() as c:
                self.assertFalse(laboratory_declared(c))
                before = c.execute(count).scalar()
            verified = self.signed_laboratory_catalog()[0]
            with self.assertRaises(DirectImportRefused) as refused:
                SqlAdvisoryStore().import_catalog(catalog=verified.catalog, checksum=verified.catalog_checksum)
            self.assertEqual(refused.exception.code, LABORATORY_ISOLATED_CODE)
            with self.database_engine.connect() as c:
                self.assertEqual(c.execute(count).scalar(), before)

        def test_declaration_lifecycle(self):
            with self.database_engine.begin() as c:
                c.execute(text("""INSERT INTO control_tower_assets(asset_key,asset_id,site_id,
                    first_seen_at,last_seen_at) VALUES ('key-a','sample','site-a',now(),now())"""))
            admin = self.admin()
            _, viewer = self.ready_operator(admin, "sbomviewer", site="site-a")
            doc = json.loads((Path(__file__).parent / "fixtures/sbom230/cyclonedx.json").read_bytes())
            digest = doc["metadata"]["component"]["hashes"][0]["content"]
            url = f"/sites/site-a/sbom/sample/{digest}"
            write = url + "/import"
            read = url + "/current"
            self.assertEqual(viewer.call("POST", write, doc).status, 403)
            self.assertEqual(admin.call("POST", write, doc, csrf=False).status, 403)
            self.assertEqual(admin.call("POST", write.replace("site-a", "site-b"), doc).status, 404)
            self.assertEqual(admin.call("POST", write, doc).body["generation"], 1)
            self.assertEqual(admin.call("POST", write, doc).body["generation"], 1)
            changed = dict(doc, version=2)
            self.assertEqual(admin.call("POST", write, changed).body["generation"], 2)
            for version in (1, 2):
                self.assertEqual(admin.call("POST", write, dict(doc, specVersion="1.7", version=version)).status, 409)
            self.assertEqual(admin.call("POST", write, dict(changed, extra=True)).status, 409)
            self.assertEqual(viewer.call("POST", read).body["graph"]["revision"], 2)
            self.assertEqual(viewer.call("POST", read.replace("site-a", "site-b")).status, 404)
            undo = url + "/rollback/2"
            self.assertEqual(admin.call("POST", undo).body["generation"], 3)
            self.assertEqual(admin.call("POST", undo).status, 409)
            self.assertEqual(admin.call("POST", write, changed).status, 409)
            self.assertEqual(viewer.call("POST", read).body["graph"]["revision"], 1)
            self.check_signed_correlation(viewer, read)
            self.assertEqual(admin.call("POST", write, dict(changed, specVersion="1.7")).status, 409)
            upgrade = dict(doc, specVersion="1.7", version=3)
            self.assertEqual(admin.call("POST", write, upgrade).body["generation"], 4)
            self.assertEqual(admin.call("POST", write, upgrade).body["generation"], 4)
            for version in (2, 3):
                self.assertEqual(admin.call("POST", write, dict(doc, version=version)).status, 409)
            self.assertEqual(admin.call("POST", url + "/rollback/4").body["generation"], 5)
            self.assertEqual(admin.call("POST", write, dict(doc, version=3)).status, 409)
            self.assertEqual(viewer.call("POST", read).body["graph"]["revision"], 1)
            with self.database_engine.begin() as c:
                self.assertEqual(c.execute(text("SELECT COUNT(*) FROM sbom_declarations")).scalar(), 3)
                self.assertEqual(c.execute(text("SELECT COUNT(*) FROM sbom_events")).scalar(), 5)
            for size in (0, 2097153):
                with self.subTest(size=size), self.assertRaises(IntegrityError) as error:
                    with self.database_engine.begin() as c:
                        c.execute(text("UPDATE sbom_declarations SET payload=:value"), {"value": bytes(size)})
                self.assertEqual(error.exception.orig.pgcode, "23514")

        def signed_laboratory_catalog(self):
            """Really verified, disposable laboratory feed content for one test."""
            from datetime import datetime, timezone, timedelta
            from unittest.mock import patch
            from app.advisory_bundle import verify_bundle
            from app.advisory_feed_registry import ReviewedFeedRegistry
            from tests import test_advisory_feed_security as fixtures

            now = datetime.now(timezone.utc)
            key = fixtures.Ed25519PrivateKey.generate()
            source_id = "test-sbom-publisher"
            data = json.loads(fixtures._fixture()[2])
            data["catalog_version"] = "test-sbom-1"
            data["source"]["name"] = "SBOM integration test"
            data["advisories"][0]["affected"] = [
                dict(ecosystem="generic", name="s1-lib", identifier="pkg:generic/s1-lib", exact_versions=["2.0.0"])]
            with patch.object(fixtures, "NOW", now):
                template = fixtures._test_registry(key, not_after=now + timedelta(days=1))
                manifest, signature, payload, _ = fixtures._signed_bundle(
                    private_key=key, registry=template, payload=json.dumps(data).encode(),
                    manifest_updates={"source_id": source_id})
            source = template.source("openassetwatch-synthetic-signed").model_copy(
                update={"source_id": source_id, "expected_catalog_source": data["source"]["name"]})
            registry = ReviewedFeedRegistry(template.source_document.model_copy(update={"sources": [source]}),
                                            template.keyring_document)
            retained = dict(manifest_bytes=manifest, signature_bytes=signature, payload_bytes=payload)
            verified = verify_bundle(**retained, source=source, registry=registry)
            return verified, data, registry, retained, source_id

        def check_signed_correlation(self, viewer, read):
            """Real verification, SQL matching and HTTP read. Supply only disposable feed state."""
            from unittest.mock import patch
            from app import main
            from app.advisory_store import SqlAdvisoryStore
            from app.advisory_sync_store import SqlAdvisorySyncStore

            verified, data, registry, retained, source_id = self.signed_laboratory_catalog()
            digest = verified.catalog_checksum
            retained["catalog_checksum"] = digest
            imported = SqlAdvisoryStore().import_catalog(catalog=verified.catalog, checksum=digest)
            row = dict(source_id=source_id, catalog_checksum=digest, import_id=imported["import_id"],
                       source=data["source"]["name"], catalog_version=data["catalog_version"],
                       publisher_key_id=verified.manifest.publisher_key_id)
            with (patch.object(main.app.state, "sbom_catalog_pins", {"site-a": {source_id: digest}}),
                  patch("app.advisory_feed_registry.load_reviewed_feed_registry", return_value=registry),
                  patch("app.source_attempts.active_sources", return_value={source_id: row}),
                  patch.object(SqlAdvisorySyncStore, "active_catalog", return_value=retained)):
                response = viewer.call("POST", read).body
                match, = response["correlations"]
                self.assertEqual((match["catalog_import_id"], match["dependency_depth"], match["basis"]),
                                 (imported["import_id"], 1, "exact-version-listed"))
                self.assertEqual(response["applicability"], "unknown")
                retained["payload_bytes"] += b" "
                self.assertEqual(viewer.call("POST", read).body["correlations"], [])
