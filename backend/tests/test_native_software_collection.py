from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from pydantic import ValidationError

from app.component_intelligence import (
    ComponentSourceSnapshot,
    component_source_snapshots_for_asset,
    native_identity_candidates,
    native_source_record_accounting,
    normalize_components_for_asset,
    resolve_native_identities,
)
from app.component_store import _apply_complete_source_snapshot
from app.endpoint_agent_contracts import EndpointInventoryRequest


NOW = datetime.now(timezone.utc).replace(microsecond=0)
COLLECTION_ID = "col_" + "1" * 32
AGENT_SOURCE_ID = "src_" + "2" * 32


def endpoint_payload(
    *,
    status: str = "complete",
    component: bool = True,
    source_id: str = "linux-dpkg",
    observed_at: datetime = NOW,
) -> dict[str, object]:
    components = []
    if component:
        components.append(
            {
                "component_type": "operating-system-package",
                "ecosystem": "deb",
                "name": "fictional-package",
                "version": "1:2.3-1",
                "package_manager": "dpkg",
                "install_scope": "system",
                "collection_source_id": source_id,
                "source_record_id": "fictional-package:amd64",
                "evidence_method": "dpkg-native-query",
                "observed_at": observed_at.isoformat(),
                "confidence": 0.95,
            }
        )
    source: dict[str, object] = {
        "source_id": source_id,
        "platform": "linux",
        "status": status,
        "observed_at": observed_at.isoformat(),
        "record_count": len(components),
        "truncated": False,
    }
    if status == "partial":
        source["limitations"] = ["malformed-records-skipped"]
    if status in {"failed", "unsupported"}:
        source["error_code"] = "package-manager-unavailable"
    return {
        "schema_version": "oaw.endpoint-inventory.v1",
        "inventory_batch_id": "batch_native_software_0001",
        "observed_at": observed_at.isoformat(),
        "inventory_mode": "complete",
        "platform": "linux",
        "software_sources": [source],
        "assets": [{"asset_id": "asset-fictional", "components": components}],
    }


def windows_endpoint_payload() -> dict[str, object]:
    payload = endpoint_payload(source_id="windows-uninstall-64")
    payload["platform"] = "windows"
    payload["software_sources"][0]["platform"] = "windows"
    component = payload["assets"][0]["components"][0]
    component.update(
        {
            "component_type": "application",
            "ecosystem": "generic",
            "package_manager": "windows-registry",
            "source_record_id": "{00000000-0000-0000-0000-000000000001}",
            "evidence_method": "windows-uninstall-registry",
        }
    )
    return payload


class NativeSoftwareContractTests(unittest.TestCase):
    def test_complete_source_is_bounded_and_component_linkage_is_required(self) -> None:
        request = EndpointInventoryRequest.model_validate(endpoint_payload())
        self.assertEqual(request.software_sources[0].record_count, 1)
        self.assertEqual(
            request.assets[0].components[0].collection_source_id,
            "linux-dpkg",
        )

        invalid = endpoint_payload()
        invalid["assets"][0]["components"][0]["evidence_ids"] = ["client-id"]
        with self.assertRaisesRegex(ValidationError, "server-issued"):
            EndpointInventoryRequest.model_validate(invalid)

    def test_unreviewed_cross_platform_and_count_mismatches_fail_closed(self) -> None:
        unreviewed = endpoint_payload(source_id="linux-shell")
        cross_platform = endpoint_payload()
        cross_platform["software_sources"][0]["platform"] = "windows"
        mismatch = endpoint_payload()
        mismatch["software_sources"][0]["record_count"] = 0
        for payload in (unreviewed, cross_platform, mismatch):
            with self.subTest(payload=payload), self.assertRaises(ValidationError):
                EndpointInventoryRequest.model_validate(payload)

    def test_native_source_scope_cannot_span_multiple_endpoint_assets(self) -> None:
        payload = endpoint_payload()
        payload["assets"].append({"asset_id": "asset-fictional-second"})
        with self.assertRaisesRegex(ValidationError, "exactly one endpoint asset"):
            EndpointInventoryRequest.model_validate(payload)

    def test_native_component_must_match_reviewed_source_contract(self) -> None:
        wrong_ecosystem = endpoint_payload()
        wrong_ecosystem["assets"][0]["components"][0]["ecosystem"] = "pypi"
        wrong_manager = endpoint_payload()
        wrong_manager["assets"][0]["components"][0]["package_manager"] = "rpm"
        wrong_method = endpoint_payload()
        wrong_method["assets"][0]["components"][0]["evidence_method"] = "shell"
        wrong_scope = endpoint_payload()
        wrong_scope["assets"][0]["components"][0]["install_scope"] = "user"
        for payload in (wrong_ecosystem, wrong_manager, wrong_method, wrong_scope):
            with self.subTest(payload=payload), self.assertRaises(ValidationError):
                EndpointInventoryRequest.model_validate(payload)

    def test_windows_registry_view_cannot_claim_package_architecture(self) -> None:
        valid = EndpointInventoryRequest.model_validate(windows_endpoint_payload())
        self.assertIsNone(valid.assets[0].components[0].architecture)

        asserted_architecture = windows_endpoint_payload()
        asserted_architecture["assets"][0]["components"][0]["architecture"] = "amd64"
        with self.assertRaisesRegex(
            ValidationError,
            "native component fields do not match the reviewed source contract",
        ):
            EndpointInventoryRequest.model_validate(asserted_architecture)

    def test_native_component_time_and_source_record_are_bound_to_snapshot(self) -> None:
        future_component = endpoint_payload()
        future_component["assets"][0]["components"][0]["observed_at"] = (
            NOW + timedelta(seconds=1)
        ).isoformat()
        duplicate_record = endpoint_payload()
        duplicate_record["assets"][0]["components"].append(
            dict(duplicate_record["assets"][0]["components"][0])
        )
        duplicate_record["software_sources"][0]["record_count"] = 2
        for payload in (future_component, duplicate_record):
            with self.subTest(payload=payload), self.assertRaises(ValidationError):
                EndpointInventoryRequest.model_validate(payload)

    def test_component_metadata_is_bounded_and_control_character_free(self) -> None:
        oversized = endpoint_payload()
        oversized["assets"][0]["components"][0]["metadata"] = {
            "install_state": "x" * 241
        }
        unsafe_key = endpoint_payload()
        unsafe_key["assets"][0]["components"][0]["metadata"] = {
            "Install Path": "not retained"
        }
        with self.assertRaises(ValidationError):
            EndpointInventoryRequest.model_validate(oversized)
        with self.assertRaises(ValidationError):
            EndpointInventoryRequest.model_validate(unsafe_key)

    def test_unsuccessful_or_ambiguous_complete_status_cannot_withdraw(self) -> None:
        failed_with_record = endpoint_payload(status="failed")
        complete_truncated = endpoint_payload()
        complete_truncated["software_sources"][0]["truncated"] = True
        partial_without_reason = endpoint_payload(status="partial")
        partial_without_reason["software_sources"][0].pop("limitations")
        for payload in (failed_with_record, complete_truncated, partial_without_reason):
            with self.subTest(payload=payload), self.assertRaises(ValidationError):
                EndpointInventoryRequest.model_validate(payload)

    def test_stale_or_future_source_time_is_rejected(self) -> None:
        stale = endpoint_payload(observed_at=NOW)
        stale["software_sources"][0]["observed_at"] = (
            NOW + timedelta(minutes=6)
        ).isoformat()
        with self.assertRaises(ValidationError):
            EndpointInventoryRequest.model_validate(stale)


class NativeSoftwareNormalizationTests(unittest.TestCase):
    def _asset_payload(self, request: EndpointInventoryRequest) -> tuple[dict, dict]:
        raw = request.model_dump(mode="json")
        asset = {
            **raw["assets"][0],
            "site_id": "site-fictional",
            "asset_id": "asset-fictional",
            "source_agent_id": AGENT_SOURCE_ID,
        }
        payload = {
            **raw,
            "site_id": "site-fictional",
            "sensor_id": AGENT_SOURCE_ID,
            "sensor_type": "endpoint-collector",
            "observation_source": "endpoint-inventory",
        }
        return asset, payload

    def test_snapshot_and_evidence_ids_are_server_derived_and_stable(self) -> None:
        request = EndpointInventoryRequest.model_validate(endpoint_payload())
        asset, payload = self._asset_payload(request)
        components = normalize_components_for_asset(
            asset=asset,
            payload=payload,
            received_at=NOW,
            source_authenticated=True,
        )
        snapshots = component_source_snapshots_for_asset(
            asset=asset,
            payload=payload,
            received_at=NOW,
            source_authenticated=True,
            canonical_collection_id=COLLECTION_ID,
        )
        self.assertEqual(len(components), 1)
        self.assertRegex(components[0].evidence_ids[0], r"^cpe_[0-9a-f]{32}$")
        self.assertEqual(len(snapshots), 1)
        self.assertRegex(snapshots[0].source_snapshot_id, r"^css_[0-9a-f]{32}$")
        self.assertEqual(snapshots[0].record_count, 1)

        repeated = component_source_snapshots_for_asset(
            asset=asset,
            payload=payload,
            received_at=NOW,
            source_authenticated=True,
            canonical_collection_id=COLLECTION_ID,
        )
        self.assertEqual(repeated, snapshots)

    def test_untrusted_or_noncanonical_input_cannot_create_source_snapshot(self) -> None:
        request = EndpointInventoryRequest.model_validate(endpoint_payload())
        asset, payload = self._asset_payload(request)
        for authenticated, collection_id in (
            (False, COLLECTION_ID),
            (True, None),
            (True, "client-chosen-id"),
        ):
            with self.subTest(authenticated=authenticated, collection_id=collection_id):
                self.assertEqual(
                    component_source_snapshots_for_asset(
                        asset=asset,
                        payload=payload,
                        received_at=NOW,
                        source_authenticated=authenticated,
                        canonical_collection_id=collection_id,
                    ),
                    (),
                )

    def test_authorized_two_thousand_record_snapshot_is_not_silently_truncated(self) -> None:
        payload = endpoint_payload()
        prototype = payload["assets"][0]["components"][0]
        payload["assets"][0]["components"] = [
            {
                **prototype,
                "name": f"fictional-package-{index:04d}",
                "source_record_id": f"fictional-package-{index:04d}:amd64",
            }
            for index in range(2_000)
        ]
        payload["software_sources"][0]["record_count"] = 2_000
        request = EndpointInventoryRequest.model_validate(payload)
        asset, canonical_payload = self._asset_payload(request)

        components = normalize_components_for_asset(
            asset=asset,
            payload=canonical_payload,
            received_at=NOW,
            source_authenticated=True,
        )
        snapshots = component_source_snapshots_for_asset(
            asset=asset,
            payload=canonical_payload,
            received_at=NOW,
            source_authenticated=True,
            canonical_collection_id=COLLECTION_ID,
        )

        self.assertEqual(len(components), 2_000)
        self.assertEqual(snapshots[0].record_count, 2_000)


def windows_registry_payload(
    records: tuple[tuple[str, str, str, str], ...],
    statuses: dict[str, str] | None = None,
) -> dict[str, object]:
    """Build a two-view Windows payload from (view, record id, name, version)."""

    components = [
        {
            "component_type": "application",
            "ecosystem": "generic",
            "name": name,
            "version": version,
            "vendor": "Fictional Vendor",
            "package_manager": "windows-registry",
            "install_scope": "system",
            "collection_source_id": f"windows-uninstall-{view}",
            "source_record_id": record_id,
            "evidence_method": "windows-uninstall-registry",
            "observed_at": NOW.isoformat(),
            "confidence": 0.9,
        }
        for view, record_id, name, version in records
    ]
    sources = [
        {
            "source_id": f"windows-uninstall-{view}",
            "platform": "windows",
            "status": (statuses or {}).get(view, "partial"),
            "observed_at": NOW.isoformat(),
            "record_count": sum(1 for record in records if record[0] == view),
            "truncated": False,
            "limitations": ["machine-scope-only"],
            **(
                {"error_code": "registry-access-denied"}
                if (statuses or {}).get(view) == "failed"
                else {}
            ),
        }
        for view in ("32", "64")
        if statuses is None or view in statuses
    ]
    return {
        "schema_version": "oaw.endpoint-inventory.v1",
        "inventory_batch_id": "batch_windows_registry_0001",
        "observed_at": NOW.isoformat(),
        "inventory_mode": "complete",
        "platform": "windows",
        "software_sources": sources,
        "assets": [{"asset_id": "asset-fictional", "components": components}],
    }


class NativeWindowsRegistryIdentityTests(NativeSoftwareNormalizationTests):
    def _normalize(self, payload: dict[str, object]):
        request = EndpointInventoryRequest.model_validate(payload)
        asset, canonical_payload = self._asset_payload(request)
        components = normalize_components_for_asset(
            asset=asset,
            payload=canonical_payload,
            received_at=NOW,
            source_authenticated=True,
        )
        snapshots = component_source_snapshots_for_asset(
            asset=asset,
            payload=canonical_payload,
            received_at=NOW,
            source_authenticated=True,
            canonical_collection_id=COLLECTION_ID,
        )
        return components, snapshots

    def _assert_fully_accounted(self, components, snapshots) -> None:
        accounting = native_source_record_accounting(components)
        for snapshot in snapshots:
            scope = (
                snapshot.site_id,
                snapshot.asset_id,
                snapshot.agent_source_id,
                snapshot.collection_source_id,
            )
            self.assertEqual(accounting.get(scope, 0), snapshot.record_count, scope)

    def test_equivalent_record_in_both_registry_views_is_one_component_in_both(self) -> None:
        components, snapshots = self._normalize(
            windows_registry_payload(
                (
                    ("32", "{A-32}", "Fictional Runtime", "14.40.1"),
                    ("64", "{A-64}", "Fictional Runtime", "14.40.1"),
                )
            )
        )
        self.assertEqual(len(components), 1)
        sources = {record[0] for record in components[0].source_records}
        self.assertEqual(sources, {"windows-uninstall-32", "windows-uninstall-64"})
        self._assert_fully_accounted(components, snapshots)

    def test_distinct_versions_stay_distinct_and_highest_keeps_base_identity(self) -> None:
        single, _ = self._normalize(
            windows_registry_payload((("64", "{B-64}", "Fictional Toolkit", "10.2.0"),))
        )
        components, snapshots = self._normalize(
            windows_registry_payload(
                (
                    ("32", "{B-32}", "Fictional Toolkit", "9.8.1"),
                    ("64", "{B-64}", "Fictional Toolkit", "10.2.0"),
                )
            )
        )
        # Pinned from the pre-correction normalizer: a single Windows install keeps its ID.
        self.assertEqual(single[0].component_id, "cmp_950a5c0da60929adf3d59265c913168e")
        by_version = {component.version: component for component in components}
        self.assertEqual(set(by_version), {"9.8.1", "10.2.0"})
        self.assertNotEqual(
            by_version["9.8.1"].component_id, by_version["10.2.0"].component_id
        )
        self.assertEqual(by_version["10.2.0"].component_id, single[0].component_id)
        self._assert_fully_accounted(components, snapshots)

    def test_architecture_specific_installations_remain_distinct(self) -> None:
        components, snapshots = self._normalize(
            windows_registry_payload(
                (
                    ("32", "{C-32}", "Fictional Redistributable (x86)", "14.40.1"),
                    ("64", "{C-64}", "Fictional Redistributable (x64)", "14.40.1"),
                )
            )
        )
        self.assertEqual(len({component.component_id for component in components}), 2)
        self._assert_fully_accounted(components, snapshots)

    def test_mixed_duplicates_versions_and_unique_records_are_fully_accounted(self) -> None:
        records = (
            ("32", "{D-32}", "Fictional Runtime", "14.40.1"),
            ("64", "{D-64}", "Fictional Runtime", "14.40.1"),
            ("64", "{D-64-B}", "fictional  runtime", "14.40.1"),
            ("32", "{E-32}", "Fictional Toolkit", "9.8.1"),
            ("64", "{E-64}", "Fictional Toolkit", "10.2.0"),
            ("64", "{F-64}", "Fictional Editor", "2.49.0"),
            ("32", "{G-32}", "Fictional Viewer", ""),
        )
        components, snapshots = self._normalize(windows_registry_payload(records))
        self.assertEqual(len(components), 5)
        self._assert_fully_accounted(components, snapshots)
        reordered, _ = self._normalize(windows_registry_payload(tuple(reversed(records))))
        self.assertEqual(
            sorted((c.component_id, c.version, c.source_records) for c in reordered),
            sorted((c.component_id, c.version, c.source_records) for c in components),
        )

    def test_non_windows_native_identity_and_fail_closed_collision_are_unchanged(self) -> None:
        components, snapshots = self._normalize(endpoint_payload())
        # Pinned from the pre-correction normalizer: non-Windows IDs must not move.
        self.assertEqual(components[0].component_id, "cmp_85e182fff966584b523f9f836790da18")
        self._assert_fully_accounted(components, snapshots)

        collision = endpoint_payload()
        prototype = collision["assets"][0]["components"][0]
        collision["assets"][0]["components"].append(
            {**prototype, "version": "1:2.4-1", "source_record_id": "fictional-package:i386"}
        )
        collision["software_sources"][0]["record_count"] = 2
        components, snapshots = self._normalize(collision)
        self.assertEqual(len(components), 1)
        accounting = native_source_record_accounting(components)
        self.assertLess(sum(accounting.values()), snapshots[0].record_count)


class NativeWindowsIdentityLifecycleTests(NativeWindowsRegistryIdentityTests):
    """Persisted identities decide which concurrent install keeps the base ID."""

    LOWER = ("32", "{B-32}", "Fictional Toolkit", "9.8.1")
    HIGHER = ("64", "{B-64}", "Fictional Toolkit", "10.2.0")
    BASE_ID = "cmp_950a5c0da60929adf3d59265c913168e"

    def _resolve(self, records, persisted, source_presence=None, statuses=None):
        components, snapshots = self._normalize(windows_registry_payload(records, statuses))
        candidates = native_identity_candidates(components)
        known = {
            component_id: version
            for component_id, version in persisted.items()
            if component_id in candidates
        }
        resolved = resolve_native_identities(components, known, source_presence or {})
        self._assert_fully_accounted(resolved, snapshots)
        return {component.version: component.component_id for component in resolved}

    def _states(self):
        lower = self._resolve((self.LOWER,), {})
        both = self._resolve((self.LOWER, self.HIGHER), {lower["9.8.1"]: "9.8.1"})
        return lower, both

    def test_persisted_lower_version_keeps_its_identity_when_higher_arrives(self) -> None:
        lower, both = self._states()
        self.assertEqual(lower["9.8.1"], self.BASE_ID)
        self.assertEqual(both["9.8.1"], lower["9.8.1"])
        self.assertNotEqual(both["10.2.0"], both["9.8.1"])

    def test_lifecycle_identities_are_stable_through_replay_removal_and_return(self) -> None:
        lower, both = self._states()
        persisted = {both["9.8.1"]: "9.8.1", both["10.2.0"]: "10.2.0"}
        replay = self._resolve((self.HIGHER, self.LOWER), persisted)
        self.assertEqual(replay, both)
        removed = self._resolve((self.LOWER,), persisted)
        self.assertEqual(removed, {"9.8.1": lower["9.8.1"]})
        returned = self._resolve((self.LOWER, self.HIGHER), persisted)
        self.assertEqual(returned, both)

    def test_lower_removal_keeps_higher_on_its_own_identity(self) -> None:
        _, both = self._states()
        persisted = {both["9.8.1"]: "9.8.1", both["10.2.0"]: "10.2.0"}
        retained = self._resolve((self.HIGHER,), persisted)
        self.assertEqual(retained, {"10.2.0": both["10.2.0"]})

    def test_in_place_upgrade_of_a_single_install_keeps_the_base_identity(self) -> None:
        upgraded = self._resolve((self.HIGHER,), {self.BASE_ID: "9.8.1"})
        self.assertEqual(upgraded, {"10.2.0": self.BASE_ID})

    def test_partial_view_cannot_hand_an_active_identity_to_another_version(self) -> None:
        active_in_32 = {self.BASE_ID: frozenset({(AGENT_SOURCE_ID, "windows-uninstall-32", True)})}
        higher_64 = (("64", "{B-64}", "Fictional Toolkit", "10.2.0"),)
        for statuses in (
            {"32": "partial", "64": "complete"},
            {"32": "failed", "64": "complete"},
            {"64": "complete"},
            {"32": "complete", "64": "complete"},
        ):
            with self.subTest(statuses=statuses):
                resolved = self._resolve(
                    higher_64, {self.BASE_ID: "9.8.1"}, active_in_32, statuses
                )
                self.assertNotEqual(resolved["10.2.0"], self.BASE_ID)

    def test_complete_upgrade_in_the_reporting_view_keeps_the_identity(self) -> None:
        upgraded = self._resolve(
            (self.HIGHER,),
            {self.BASE_ID: "9.8.1"},
            {self.BASE_ID: frozenset({(AGENT_SOURCE_ID, "windows-uninstall-64", True)})},
            {"32": "complete", "64": "complete"},
        )
        self.assertEqual(upgraded, {"10.2.0": self.BASE_ID})
        partial = self._resolve(
            (self.HIGHER,),
            {self.BASE_ID: "9.8.1"},
            {self.BASE_ID: frozenset({(AGENT_SOURCE_ID, "windows-uninstall-64", True)})},
            {"32": "complete", "64": "partial"},
        )
        self.assertNotEqual(partial["10.2.0"], self.BASE_ID)

    def test_another_agents_presence_never_hands_over_its_identity(self) -> None:
        other = "agent_" + "8" * 32
        for active in (True, False):
            with self.subTest(other_presence_active=active):
                resolved = self._resolve(
                    (self.HIGHER,),
                    {self.BASE_ID: "9.8.1"},
                    {self.BASE_ID: frozenset({(other, "windows-uninstall-64", active)})},
                    {"32": "complete", "64": "complete"},
                )
                self.assertNotEqual(resolved["10.2.0"], self.BASE_ID)

    def test_windows_evidence_ids_are_version_specific_and_others_unchanged(self) -> None:
        lower, _ = self._normalize(windows_registry_payload((("64", "{K}", "Fictional Toolkit", "9.8.1"),)))
        higher, _ = self._normalize(windows_registry_payload((("64", "{K}", "Fictional Toolkit", "10.2.0"),)))
        self.assertEqual(lower[0].component_id, higher[0].component_id)
        self.assertRegex(lower[0].evidence_ids[0], r"^cpv_[0-9a-f]{32}$")
        self.assertNotEqual(lower[0].evidence_ids, higher[0].evidence_ids)
        again, _ = self._normalize(windows_registry_payload((("64", "{K}", "Fictional Toolkit", "9.8.1"),)))
        self.assertEqual(again[0].evidence_ids, lower[0].evidence_ids)
        linux, _ = self._normalize(endpoint_payload())
        self.assertRegex(linux[0].evidence_ids[0], r"^cpe_[0-9a-f]{32}$")

    def test_previously_persisted_mixed_candidates_keep_their_identities(self) -> None:
        # State written by the stateless rule: the highest version holds the base ID.
        first = self._resolve((self.LOWER, self.HIGHER), {})
        self.assertEqual(first["10.2.0"], self.BASE_ID)
        persisted = {first["9.8.1"]: "9.8.1", first["10.2.0"]: "10.2.0"}
        self.assertEqual(self._resolve((self.HIGHER, self.LOWER), persisted), first)
        self.assertEqual(
            self._resolve((self.LOWER,), persisted), {"9.8.1": first["9.8.1"]}
        )

    def test_equivalent_views_and_non_windows_components_are_not_reassigned(self) -> None:
        both_views = (
            ("32", "{A-32}", "Fictional Runtime", "14.40.1"),
            ("64", "{A-64}", "Fictional Runtime", "14.40.1"),
        )
        stateless = self._resolve(both_views, {})
        self.assertEqual(self._resolve(both_views, {stateless["14.40.1"]: "14.40.1"}), stateless)
        components, _ = self._normalize(endpoint_payload())
        self.assertEqual(native_identity_candidates(components), frozenset())
        resolved = resolve_native_identities(
            components, {components[0].component_id: "0.1"}
        )
        self.assertEqual(
            [c.component_id for c in resolved], ["cmp_85e182fff966584b523f9f836790da18"]
        )


class _Result:
    def __init__(self, *, rows=(), scalar=None) -> None:
        self.rows = list(rows)
        self.scalar = scalar

    def mappings(self) -> "_Result":
        return self

    def all(self) -> list[dict[str, object]]:
        return self.rows

    def scalar_one_or_none(self) -> object:
        return self.scalar


class _PresenceConnection:
    def __init__(self, *, any_active: bool) -> None:
        self.calls: list[tuple[str, dict[str, object]]] = []
        self.any_active = any_active

    def execute(self, statement: object, params: dict[str, object] | None = None) -> _Result:
        sql = str(statement)
        values = params or {}
        self.calls.append((sql, values))
        if "SELECT component_id, source_record_id" in sql:
            return _Result(rows=[{"component_id": "cmp_" + "3" * 32, "source_record_id": "pkg:amd64"}])
        if "UPDATE component_source_presence" in sql:
            return _Result(scalar=values["component_id"])
        if "SELECT 1" in sql and "component_source_presence" in sql:
            return _Result(scalar=1 if self.any_active else None)
        return _Result()


class NativeSoftwarePresenceTests(unittest.TestCase):
    def _snapshot(self, status: str) -> ComponentSourceSnapshot:
        return ComponentSourceSnapshot(
            source_snapshot_id="css_" + "4" * 32,
            canonical_collection_id=COLLECTION_ID,
            site_id="site-fictional",
            asset_id="asset-fictional",
            agent_source_id=AGENT_SOURCE_ID,
            collection_source_id="linux-dpkg",
            platform="linux",
            collection_status=status,
            observed_at=NOW,
            record_count=0,
            truncated=False,
            error_code=None,
            limitations=(),
        )

    def test_only_complete_source_omission_retires_presence(self) -> None:
        partial = _PresenceConnection(any_active=False)
        self.assertEqual(
            _apply_complete_source_snapshot(
                partial,
                snapshot=self._snapshot("partial"),
                observed_ids=set(),
            ),
            0,
        )
        self.assertEqual(partial.calls, [])

        complete = _PresenceConnection(any_active=False)
        self.assertEqual(
            _apply_complete_source_snapshot(
                complete,
                snapshot=self._snapshot("complete"),
                observed_ids=set(),
            ),
            1,
        )
        sql = "\n".join(call[0] for call in complete.calls)
        self.assertIn("UPDATE component_source_presence", sql)
        self.assertIn("AND site_id = :site_id", sql)
        self.assertIn("AND asset_id = :asset_id", sql)
        self.assertIn("AND agent_source_id = :agent_source_id", sql)
        self.assertIn("AND collection_source_id = :collection_source_id", sql)
        self.assertIn("AND last_observed_at <= :observed_at", sql)
        self.assertIn("UPDATE asset_components", sql)
        self.assertIn("'not-observed'", sql)
        self.assertNotIn("DELETE FROM", sql)

    def test_shared_component_stays_active_while_another_source_is_present(self) -> None:
        connection = _PresenceConnection(any_active=True)
        self.assertEqual(
            _apply_complete_source_snapshot(
                connection,
                snapshot=self._snapshot("complete"),
                observed_ids=set(),
            ),
            1,
        )
        sql = "\n".join(call[0] for call in connection.calls)
        self.assertNotIn("UPDATE asset_components", sql)
        history = next(params for query, params in connection.calls if "'not-observed'" in query)
        self.assertTrue(history["any_active"])


class NativeSoftwareUiTests(unittest.TestCase):
    def test_native_source_and_component_state_use_text_safe_rendering(self) -> None:
        page = (
            Path(__file__).resolve().parents[1] / "app" / "static" / "index.html"
        ).read_text(encoding="utf-8")
        component_render = page[
            page.index('const componentSection = document.createElement("section")') :
            page.index('const vulnerabilitySection = document.createElement("section")')
        ]
        source_render = page[
            page.index("const softwareSources = Array.isArray(agent.software_sources)") :
            page.index("function renderEvidence(data)")
        ]
        for rendered in (component_render, source_render):
            self.assertNotIn("innerHTML", rendered)
            self.assertIn("textContent", rendered)
            self.assertIn("text(source.", rendered)
        self.assertIn('component.active ? "current" : "no longer observed"', component_render)
        self.assertIn("last_successful_complete_at", source_render)


if __name__ == "__main__":
    unittest.main()
