from __future__ import annotations

import os
import unittest
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from fastapi import HTTPException

from app.ai_advisor import (
    DeterministicDemoProvider,
    ReadOnlyHubTools,
    build_tool_context,
    select_tools,
)
from app.main import (
    ADMIN_TOKEN_ENV,
    admin_evaluate_kev,
    api_asset_kev_records,
    api_kev_records,
    api_kev_status,
)
from app.operator_access import OperatorAccessError
from tests.operator_reads import held_route_body, held_route_refusal, operator_request, operator_session


NOW = datetime(2099, 1, 4, 12, 0, tzinfo=timezone.utc)
INDEX = Path(__file__).resolve().parents[1] / "app" / "static" / "index.html"
MATCH_ID = "vmt_" + "1" * 32
COMPONENT_ID = "cmp_" + "2" * 32
ADVISORY_ID = "adv_" + "3" * 32
KEV_RECORD_ID = "kev_" + "4" * 64


IDENTITY_BASIS = {
    "ecosystem": "generic", "canonical_identifier": None, "normalized_name": "fictional component",
    "vendor": "fictional vendor", "architecture": None, "asset_platform": None,
    "mapping": {"state": "unmapped", "reviewed_product": None, "candidate_products": [], "catalog_version": None},
}


def kev_match(*, ransomware_status: str = "Unknown", **updates) -> dict:
    """A match row as the store reads it, with its latest evaluation record."""

    value = {
        "match_id": MATCH_ID,
        "site_id": "site-kev",
        "asset_id": "asset-kev",
        "component_id": COMPONENT_ID,
        "advisory_id": ADVISORY_ID,
        "match_status": "affected",
        "match_confidence": 1.0,
        "installed_version": "1.0.0",
        "fixed_version": "2.0.0",
        "affected_range": "<2.0.0",
        "component_name": "Fictional Component",
        "ecosystem": "generic",
        "severity": "high",
        "known_exploited": False,
        "source": "Synthetic Advisory Laboratory",
        "source_record_id": "OAW-SYNTH-2099-0001",
        "catalog_version": "synthetic-2099.1",
        "source_license": "Apache-2.0",
        "provenance": "Fictional test data.",
        "aliases": ["CVE-2099-10001"],
        "references": [],
        "component_freshness": "fresh",
        "evaluated_at": NOW,
        "advisory_checksum": "a" * 64,
        "evaluated_advisory_checksum": "a" * 64,
        "evaluated_status": "affected",
        "evaluated_version": "1.0.0",
        "evaluation_recorded_at": NOW,
        "component_identity": deepcopy(IDENTITY_BASIS),
        "reason_codes": ["installed-version-in-affected-range"],
        "kev": {
            "status": "known_exploited",
            "source_id": "cisa-kev-official",
            "freshness": "fresh",
            "catalog_version": "2099.01.03",
            "exact_cve_aliases": ["CVE-2099-10001"],
            "records": [
                {
                    "kev_record_id": KEV_RECORD_ID,
                    "cve_id": "CVE-2099-10001",
                    "priority_status": "known_exploited",
                    "vendor_project": "Fictional Vendor",
                    "product": "Fictional Component",
                    "date_added": "2099-01-01",
                    "required_action": "Review the fictional component.",
                    "cisa_due_date": "2099-01-31",
                    "ransomware_campaign_status": ransomware_status,
                    "source_freshness": "fresh",
                    "adjusted_weight": 12.0,
                }
            ],
        },
    }
    value.update(updates)
    # The joined (current) revision and activation the store reads with the
    # row; by default the revision named by ``advisory_checksum``.
    value.setdefault("catalog_advisory_checksum", value["advisory_checksum"])
    value.setdefault("advisory_activation", 0)
    value.setdefault("evaluated_advisory_activation", 0)
    return value


def kev_tools(*, ransomware_status: str = "Unknown", matches=None) -> ReadOnlyHubTools:
    return ReadOnlyHubTools(
        sites=[{"site_id": "site-kev", "name": "Synthetic KEV Site"}],
        sensors=[],
        assets=[],
        components=[
            {
                "component_id": COMPONENT_ID,
                "site_id": "site-kev",
                "asset_id": "asset-kev",
                "component_type": "application",
                "ecosystem": "generic",
                "name": "Fictional Component",
                "version": "1.0.0",
                "source_type": "endpoint-collector",
                "source_id": "agent-kev",
                "freshness": "fresh",
                "confidence": 1.0,
                "active": True,
                "observed_at": NOW,
            }
        ],
        vulnerability_matches=matches if matches is not None else [kev_match(ransomware_status=ransomware_status)],
        kev_status={
            "status": "available",
            "source_id": "cisa-kev-official",
            "freshness": "fresh",
            "active_catalog": {
                "import_id": "kevimp_" + "5" * 32,
                "catalog_version": "2099.01.03",
                "catalog_date_released": NOW,
                "payload_sha256": "6" * 64,
            },
            "current_factor_count": 1,
            "current_match_count": 1,
        },
        now=NOW,
    )


def setUpModule() -> None:
    # Protected reads take the operator session (checkpoint 2).
    unittest.enterModuleContext(operator_session())
    # Held reads refuse every session; these tests exercise their retained bodies.
    unittest.enterModuleContext(held_route_body())


class KevApiTests(unittest.TestCase):
    def test_read_endpoints_require_configured_token_and_forward_bounded_filters(self) -> None:
        with patch.dict(os.environ, {ADMIN_TOKEN_ENV: "unit-test-admin"}, clear=True):
            # A held read: no session is unauthenticated, and every session is refused.
            with held_route_refusal():
                for request, refusal in ((operator_request(session=False), (401, "authentication_required")),
                                         (operator_request(session=False, admin_token="unit-test-admin"),
                                          (401, "authentication_required")),
                                         (operator_request(), (403, "permission_denied"))):
                    with self.assertRaises(OperatorAccessError) as raised:
                        api_kev_status(request=request)
                    self.assertEqual((raised.exception.status, raised.exception.code), refusal)

            store = Mock()
            store.list_records.return_value = {
                "items": [], "total": 0, "limit": 25, "offset": 10, "truncated": False
            }
            with patch("app.main._kev_store", return_value=store):
                response = api_kev_records(
                    cve="cve-2099-10001",
                    vendor_project="Fictional Vendor",
                    ransomware_status="Unknown",
                    date_added_from=None,
                    due_date_to=None,
                    site_id="site-kev",
                    asset_id="asset-kev",
                    currently_affected=True,
                    priority="known_exploited",
                    limit=25,
                    offset=10,
                    request=operator_request(),
                )
            self.assertEqual(response["limit"], 25)
            self.assertEqual(store.list_records.call_args.kwargs["site_id"], "site-kev")
            self.assertTrue(store.list_records.call_args.kwargs["currently_affected"])

    def test_asset_lookup_and_mutation_fail_closed_without_secret(self) -> None:
        store = Mock()
        store.asset_records.return_value = {"items": [], "total": 0, "limit": 20, "offset": 0}
        with patch.dict(os.environ, {}, clear=True), patch("app.main._kev_store", return_value=store):
            # The read no longer depends on the administrative secret; it is held for every session.
            with held_route_refusal(), self.assertRaises(OperatorAccessError) as read_error:
                api_asset_kev_records(
                    asset_id="asset-kev",
                    site_id="site-kev",
                    limit=20,
                    request=operator_request(),
                )
            self.assertEqual((read_error.exception.status, read_error.exception.code), (403, "permission_denied"))
            store.asset_records.assert_not_called()
            with self.assertRaises(HTTPException) as raised:
                admin_evaluate_kev(admin_token=None)
            self.assertEqual(raised.exception.status_code, 503)


class KevAiTests(unittest.TestCase):
    def test_kev_tools_are_read_only_site_scoped_and_cite_server_ids(self) -> None:
        tools = kev_tools()
        selected = select_tools("Explain this KEV record, risk, and CISA due date")
        for tool_name in ("kev_records_for_matches", "kev_catalog_status", "kev_risk_contribution"):
            self.assertIn(tool_name, selected)
        result = tools.run("kev_records_for_matches", site_id="site-kev", asset_id="asset-kev")
        self.assertEqual(result["items"][0]["match_id"], MATCH_ID)
        context, _, evidence = build_tool_context(
            tools,
            question="Explain this KEV vulnerability, risk, and CISA due date",
            site_id="site-kev",
            asset_id="asset-kev",
        )
        answer = DeterministicDemoProvider().generate(
            question="Explain this KEV vulnerability, risk, and CISA due date",
            context=context,
        )
        self.assertIn(MATCH_ID, answer.answer)
        self.assertIn(ADVISORY_ID, answer.answer)
        self.assertIn(KEV_RECORD_ID, answer.answer)
        self.assertIn("unconfirmed, not No", answer.answer)
        self.assertIn("not a local SLA", answer.answer)
        self.assertIn("does not establish local exploitation", answer.answer)
        self.assertIn(KEV_RECORD_ID, answer.evidence_ids)
        self.assertIn(KEV_RECORD_ID, {item.evidence_id for item in evidence})
        for forbidden in ("activate", "rollback", "evaluate", "patch", "execute_required_action"):
            self.assertNotIn(forbidden, ReadOnlyHubTools.allowlist)
            with self.assertRaisesRegex(ValueError, "allowlisted"):
                tools.run(forbidden, site_id="site-kev")

    def test_known_ransomware_means_cisa_confirmation_not_local_activity(self) -> None:
        context, _, _ = build_tool_context(
            kev_tools(ransomware_status="Known"),
            question="Explain the KEV ransomware vulnerability",
            site_id="site-kev",
            asset_id="asset-kev",
        )
        answer = DeterministicDemoProvider().generate(
            question="Explain the KEV ransomware vulnerability",
            context=context,
        )
        self.assertIn("CISA reports confirmed ransomware campaign use", answer.answer)
        self.assertIn("active ransomware", answer.answer)
        self.assertIn("does not establish", answer.answer)

    def test_shared_kev_record_remains_global_and_risk_binding_stays_on_match(self) -> None:
        first = kev_tools()
        first_match = kev_match()
        second_match = kev_match(
            match_id="vmt_" + "7" * 32,
            site_id="site-other",
            asset_id="asset-other",
            component_id="cmp_" + "8" * 32,
        )
        finding_other = {
            "finding_id": "fnd_other",
            "rule_id": "vulnerable-component",
            "category": "vulnerability",
            "title": "Other finding",
            "severity": "high",
            "confidence": 1.0,
            "status": "active",
            "site_id": "site-other",
            "asset_id": "asset-other",
            "evidence_observed_at": NOW,
            "evidence_freshness": "fresh",
            "evidence": [{"evidence_type": "vulnerability-match", "evidence_ref": second_match["match_id"]}],
        }
        finding_first = {
            **finding_other,
            "finding_id": "fnd_first",
            "title": "First finding",
            "site_id": "site-kev",
            "asset_id": "asset-kev",
            "evidence": [{"evidence_type": "vulnerability-match", "evidence_ref": MATCH_ID}],
        }
        tools = ReadOnlyHubTools(
            sites=[{"site_id": "site-kev"}, {"site_id": "site-other"}],
            sensors=[],
            assets=[],
            components=first.components,
            vulnerability_matches=[first_match, second_match],
            findings=[finding_other, finding_first],
            asset_risks=[
                {"site_id": "site-other", "asset_id": "asset-other", "score": 91, "factors": []},
                {"site_id": "site-kev", "asset_id": "asset-kev", "score": 42, "factors": []},
            ],
            now=NOW,
        )
        context, _, evidence = build_tool_context(
            tools,
            question="Explain the KEV vulnerability risk contribution",
            site_id=None,
            asset_id=None,
        )
        kev_evidence = [item for item in evidence if item.evidence_id == KEV_RECORD_ID]
        self.assertEqual(len(kev_evidence), 1)
        self.assertIsNone(kev_evidence[0].site_id)
        self.assertIsNone(kev_evidence[0].asset_id)
        answer = DeterministicDemoProvider().generate(
            question="Explain the KEV vulnerability risk contribution",
            context=context,
        )
        self.assertIn(MATCH_ID, answer.answer)
        self.assertIn("fnd_first", answer.answer)
        self.assertNotIn("fnd_other contributes", answer.answer)


class KevUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.page = INDEX.read_text(encoding="utf-8")

    def test_ui_labels_semantics_and_uses_text_only_rendering(self) -> None:
        for value in (
            "Known Exploited",
            "Known Ransomware Campaign",
            "CISA KEV due date",
            "unconfirmed (not No)",
            "Local exploitation, compromise, and active ransomware are not established",
            "CISA guidance (text only, not executed)",
        ):
            self.assertIn(value, self.page)
        render = self.page[self.page.index("function renderAssetDetail"):self.page.index("function renderCollectors")]
        self.assertIn("kevGuidance.textContent", render)
        self.assertNotIn("innerHTML", render)

    def test_existing_responsive_dashboard_structure_is_preserved(self) -> None:
        self.assertIn(".settings-grid", self.page)
        self.assertIn("@media", self.page)
        self.assertIn('id="kev-status"', self.page)


class AdvisoryRevisionAdvisorTests(unittest.TestCase):
    """The Advisor applies the reader's evaluation-record rule and offers nothing of an unverified revision."""

    QUESTION = "Which fixed version is available for this vulnerable component?"

    def view(self, **updates):
        tools = kev_tools(matches=[kev_match(**updates)])
        return tools, tools.run("vulnerability_evidence", site_id="site-kev")["items"][0]

    def answer(self, tools):
        context, _, evidence = build_tool_context(tools, question=self.QUESTION, site_id="site-kev",
                                                  asset_id="asset-kev")
        return DeterministicDemoProvider().generate(question=self.QUESTION, context=context), evidence

    def assert_withheld(self, item):
        self.assertEqual(item["severity"], "unknown")
        self.assertEqual((item["aliases"], item["kev"]["records"]), ([], []))
        self.assertEqual(item["catalog_version"], "")
        self.assertIsNone(item["fixed_version"])
        self.assertIsNone(item["affected_range"])

    def test_the_reader_and_the_advisor_agree_on_incoherent_records(self) -> None:
        from app.critical_exposure import bind_advisory_evidence

        cases = {
            "older record without an identity basis": {"component_identity": None},
            "record later than the match": {"evaluation_recorded_at": NOW.replace(second=1)},
            "malformed identity basis": {"component_identity": {"mapping": {"reviewed_product": {"vendor": "x"}}}},
        }
        row = {"advisory_id": ADVISORY_ID, "checksum": "a" * 64, "current": True}
        for name, updates in cases.items():
            with self.subTest(case=name):
                self.assertEqual(bind_advisory_evidence(kev_match(**updates), [row])["state"], "unavailable")
                _, item = self.view(**updates)
                self.assertEqual(item["advisory_revision_state"], "unavailable")
                self.assert_withheld(item)
        _, item = self.view()
        self.assertEqual(item["advisory_revision_state"], "verified")
        self.assertEqual((item["fixed_version"], item["severity"]), ("2.0.0", "high"))

    def test_a_pending_match_offers_no_fixed_version(self) -> None:
        tools, item = self.view(advisory_checksum="b" * 64)
        self.assertEqual(item["advisory_revision_state"], "pending-reevaluation")
        self.assert_withheld(item)
        self.assertEqual(tools.run("fixed_version_availability", site_id="site-kev")["items"], [])
        answer, _ = self.answer(tools)
        self.assertNotIn("2.0.0", answer.answer)
        self.assertNotIn("<2.0.0", answer.answer)
        self.assertIn("ADVISORY_REVISION_REEVALUATION_PENDING", answer.answer)
        verified, _ = self.answer(kev_tools())
        self.assertIn("2.0.0", verified.answer)

    def test_unavailable_records_are_not_described_as_another_revision(self) -> None:
        tools, _ = self.view(evaluated_advisory_checksum=None)
        _, evidence = self.answer(tools)
        summary = next(item.summary for item in evidence if item.evidence_id == MATCH_ID)
        self.assertIn("ADVISORY_REVISION_EVIDENCE_UNAVAILABLE", summary)
        self.assertNotIn("not the current one", summary)

    def test_the_catalog_record_is_described_from_a_verified_match(self) -> None:
        pending = kev_match(advisory_checksum="a" * 64, evaluated_advisory_checksum="b" * 64)
        current = kev_match(match_id="vmt_" + "9" * 32, component_id="cmp_" + "8" * 32)
        _, evidence = self.answer(kev_tools(matches=[pending, current]))
        summary = next(item.summary for item in evidence if item.evidence_id == ADVISORY_ID)
        self.assertIn("synthetic-2099.1", summary)
        self.assertIn("Apache-2.0", summary)
        self.assertNotIn("(, )", summary)


if __name__ == "__main__":
    unittest.main()
