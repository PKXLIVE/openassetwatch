import unittest
from pathlib import Path
from unittest.mock import Mock

from app.sbom_service import preview


class PreviewTest(unittest.TestCase):
    def setUp(self):
        self.body = (Path(__file__).parent / "fixtures/sbom230/cyclonedx.json").read_bytes()
        self.store = Mock()
        self.row = dict(current=True, canonical_identifier="pkg:generic/s1-lib", ecosystem="generic",
                        catalog_import_id="import-a", source="example", checksum="a" * 64,
                        advisory_id="adv_example", affected_id="entry", exact_versions=["2.0.0"])
        self.store.list_advisories_for_matching.return_value = [self.row]

    def read(self, allowed=("import-a",)):
        return preview(self.body, site_id="lab-a", store=self.store, allowed_imports=allowed)

    def test_exact_declaration_not_installation(self):
        result = self.read()
        self.assertEqual(result["graph"].site_id, "lab-a")
        self.assertEqual(result["correlations"][0]["purl"], "pkg:generic/s1-lib@2.0.0")
        self.assertEqual(result["correlations"][0]["basis"], "exact-version-listed")
        self.assertEqual(result["installation_status"], "unknown")

    def test_no_approved_imports(self):
        self.assertEqual(self.read(())["correlations"], [])
        self.store.list_advisories_for_matching.assert_not_called()

    def test_both_formats_preserve_range_evidence_and_distance(self):
        boundary = dict(range_id="r1", introduced="2.0.0", fixed="3.0.0")
        self.store.list_advisories_for_matching.return_value = [
            dict(self.row, ecosystem="npm", canonical_identifier="pkg:npm/s1-lib", exact_versions=[], ranges=[boundary]),
            dict(self.row, ecosystem="npm", canonical_identifier="pkg:npm/s1-leaf", exact_versions=[], ranges=[boundary]),
        ]
        for name in ("cyclonedx.json", "spdx.json"):
            with self.subTest(name=name):
                self.body = (Path(__file__).parent / "fixtures/sbom230" / name).read_bytes()
                self.body = self.body.replace(b"pkg:generic/", b"pkg:npm/")
                result = self.read()
                direct, indirect = result["correlations"]
                self.assertEqual((direct["dependency_depth"], direct["basis"], direct["range_ids"]),
                                 (1, "declared-version-in-range", ["r1"]))
                self.assertEqual((indirect["dependency_depth"], indirect["basis"], indirect["range_ids"]),
                                 (2, "identity-only", []))
                self.assertEqual(result["applicability"], "unknown")

    def test_range_uncertainty_never_promotes_to_affected(self):
        self.store.list_advisories_for_matching.return_value = [
            dict(self.row, exact_versions=[], ranges=[dict(range_id="r1", introduced="1.0.0")])]
        self.assertEqual(self.read()["correlations"][0]["basis"], "identity-only")
        self.body = self.body.replace(b"pkg:generic/", b"pkg:npm/")
        for change in (dict(platforms=["windows"]), dict(architectures=["amd64"]),
                       dict(ranges=[dict(range_id="r1", introduced="unsupported")]),
                       dict(ranges=[dict(range_id="r1", introduced="2.0.0", introduced_inclusive=False)])):
            row = dict(self.row, ecosystem="npm", canonical_identifier="pkg:npm/s1-lib",
                       exact_versions=[], ranges=[dict(range_id="r1", introduced="1.0.0")])
            self.store.list_advisories_for_matching.return_value = [dict(row, **change)]
            self.assertEqual(self.read()["correlations"][0]["basis"], "identity-only")

    def test_scope(self):
        for changes in (dict(current=False), dict(withdrawn_at="now"), dict(catalog_import_id="other"),
                        dict(canonical_identifier="pkg:generic/other"), dict(ecosystem="other")):
            self.store.list_advisories_for_matching.return_value = [dict(self.row, **changes)]
            self.assertEqual(self.read()["correlations"], [])

    def test_unresolved_scope_or_range(self):
        for changes in (dict(platforms=["linux"]), dict(exact_versions=[]), dict(architectures=["amd64"])):
            self.store.list_advisories_for_matching.return_value = [dict(self.row, **changes)]
            self.assertEqual(self.read()["correlations"][0]["basis"], "identity-only")

    def test_overflow_refuses_partial_result(self):
        self.store.list_advisories_for_matching.return_value = [self.row] * 4097
        with self.assertRaises(OverflowError):
            self.read()



class TrustedCatalogTest(unittest.TestCase):
    def test_deployment_pins(self):
        from app.sbom_service import configured_pins
        import json
        pins = {"lab-a": {"vendor": "a"*64}}
        self.assertEqual(configured_pins(None), {})
        self.assertEqual(configured_pins(json.dumps(pins)), pins)
        for raw in ('{"lab-a": {}, "lab-a": {}}', '{"lab-a": {"vendor":"bad"}}', '[]', '{"a":null}'):
            with self.assertRaises(ValueError):
                configured_pins(raw)

    def test_exact_scope_and_trust(self):
        from app.sbom_service import approved_ids
        row = dict(source_id="vendor", catalog_checksum="a"*64, import_id="i", source="Vendor",
                   catalog_version="v1", publisher_key_id="k")
        pins = {"lab-a":{"vendor":"a"*64}}
        for site, changes, trusted, expected in (
            ("lab-a", {}, True, {"i"}), ("lab-b", {}, True, set()),
            ("lab-a", {"catalog_checksum":"b"*64}, True, set()),
            ("lab-a", {"catalog_version":"synthetic-lab:v1"}, True, set()),
            ("lab-a", {"source":"Synthetic Laboratory"}, True, set()),
            ("lab-a", {}, False, set()),
        ):
            with self.subTest(site=site, changes=changes):
                self.assertEqual(approved_ids(site, pins, [dict(row, **changes)], lambda _: trusted), expected)

    def test_registration_and_size_policy(self):
        path = Path(__file__).parents[1] / "app/main.py"
        source = path.read_text(encoding="utf8")
        self.assertIn("build_sbom_router(store=", source)
        self.assertIn('path.endswith("/sbom/preview")', source)

class RuntimeTest(unittest.TestCase):
    def test_flat_route_and_session_controls(self):
        import importlib.util
        if not importlib.util.find_spec("fastapi"):
            self.skipTest("requires the backend environment")
        from unittest.mock import patch
        from tests.http_server import LiveServer
        from app import main

        route = "/api/v1/sites/{site_id}/sbom/preview"
        self.assertEqual(sum(r.path == route for r in main.app.routes), 1)
        server = LiveServer(main.app)
        server.__enter__()
        self.addCleanup(server.__exit__)
        path = route.format(site_id="lab-a")
        payload = (Path(__file__).parent / "fixtures/sbom230/cyclonedx.json").read_bytes()
        self.assertIn(server.request("POST", path, raw_body=payload)[0], (401, 403))
        with (patch("app.sbom_api.operator_site_post", return_value={}) as auth,
              patch("app.sbom_api.operator_site_reconfirm") as confirm,
              patch("app.sbom_api.operator_site_done")):
            status, response = server.request("POST", path, raw_body=payload + b" " * 18000)
            self.assertEqual(status, 200, response)
            self.assertEqual(response["correlation_scope"], "no-approved-imports")
            self.assertEqual(response["graph"]["site_id"], "lab-a")
            self.assertEqual(auth.call_args.args[1:], ("inventory.read", "lab-a"))
            self.assertEqual([c.args[-1] for c in confirm.call_args_list],
                             ["findings.read", "inventory.read", "findings.read"])
            # An early 413 can race urllib's sendall. Ask for admission before
            # sending the body, then test actual overflow without Content-Length.
            from http.client import HTTPConnection
            from urllib.parse import urlsplit
            import asyncio

            limit = 2 << 20
            endpoint = urlsplit(server.base)
            connection = HTTPConnection(endpoint.hostname, endpoint.port, timeout=10)
            try:
                connection.request("POST", path, headers={
                    "Content-Type": "application/json", "Content-Length": str(limit + 1),
                    "Expect": "100-continue",
                })
                self.assertEqual(connection.getresponse().status, 413)
            finally:
                connection.close()

            async def streamed(size):
                chunks = iter(((b" " * (size - 1), True), (b" ", False)))
                statuses = []

                async def receive():
                    data, more = next(chunks)
                    return {"type": "http.request", "body": data, "more_body": more}

                async def send(event):
                    if event["type"] == "http.response.start":
                        statuses.append(event["status"])

                async def accepted(scope, replay, send):
                    self.assertEqual(len((await replay())["body"]), limit)
                    statuses.append(200)

                scope = {"type": "http", "method": "POST", "path": path, "headers": []}
                await main.BoundedRequestBodyMiddleware(accepted)(scope, receive, send)
                return statuses

            self.assertEqual(asyncio.run(streamed(limit)), [200])
            self.assertEqual(asyncio.run(streamed(limit + 1)), [413])
