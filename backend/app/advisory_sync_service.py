"""One-shot trusted advisory synchronization, activation, and rollback service."""

from __future__ import annotations

import hashlib
import inspect
import json
import logging
import re
import stat
import time
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Protocol
from urllib.parse import urlsplit

from sqlalchemy import bindparam, text

from .advisory_bundle import (
    BundleVerificationError,
    VerifiedBundle,
    preview_bundle,
    verify_bundle,
    verify_manifest,
    verify_retained_bundle,
)
from .advisory_catalog import AdvisoryCatalog, CatalogValidationError, parse_catalog_bytes
from .advisory_feed_registry import (
    FeedSource,
    RegistryError,
    ReviewedFeedRegistry,
    is_laboratory_source,
    load_reviewed_feed_registry,
)
from .advisory_mirror import (
    MirrorCatalogEntry,
    MirrorSecurityError,
    verify_bundle_against_mirror_entry,
    verify_mirror_artifact,
    verify_mirror_index,
)
from .advisory_store import (
    LABORATORY_ISOLATED_CODE,
    LABORATORY_ISOLATED_SUMMARY,
    SqlAdvisoryStore,
    advisory_evaluation_scope,
    advisory_id_for,
    import_catalog,
    laboratory_write_refused,
)
from .advisory_sync_store import AdvisorySyncStoreError, SqlAdvisorySyncStore, _project_catalog
from .advisory_transport import (
    AdvisoryDownloader,
    DownloadSecurityError,
    PrivateStagingArea,
    StagingSecurityError,
    read_single_link_file,
)
from .vulnerability_service import evaluate_vulnerabilities, record_finding_obligations
from .finding_service import evaluate_findings
from .kev_catalog import (
    KevCatalog,
    KevValidationError,
    changed_cves,
    parse_kev_catalog_bytes,
    preview_kev_catalog,
)
from .kev_store import import_kev_catalog
from .product_identity import ProductMappingCatalog, load_configured_product_mappings
from .vendor_advisory_import import (
    VendorImportError,
    check_source_revision,
    check_vendor_history,
    check_vendor_identifiers,
    parse_bound_profile,
    verify_vendor_catalog,
)


LOGGER = logging.getLogger(__name__)
MAX_TARGETED_ADVISORIES = 20_000
MAX_CHANGED_ADVISORIES = MAX_TARGETED_ADVISORIES * 2
LOCAL_FIXTURE_ROOT = Path(__file__).resolve().parents[1] / "advisory_feeds" / "fixtures"


class AdvisoryAdapter(Protocol):
    """Extension boundary for reviewed source-specific normalization."""

    adapter_type: str
    adapter_version: str

    def catalog_bytes(self, bundle: VerifiedBundle) -> bytes: ...


class OawCatalogV1Adapter:
    adapter_type = "oaw-catalog-v1"
    adapter_version = "1"

    def catalog_bytes(self, bundle: VerifiedBundle) -> bytes:
        return bundle.catalog_bytes


class CisaKevV1Adapter:
    adapter_type = "cisa-kev-v1"
    adapter_version = "1"

    def catalog_bytes(self, bundle: VerifiedBundle) -> bytes:
        return bundle.catalog_bytes


ADAPTERS: dict[str, AdvisoryAdapter] = {
    OawCatalogV1Adapter.adapter_type: OawCatalogV1Adapter(),
    CisaKevV1Adapter.adapter_type: CisaKevV1Adapter(),
}


class AdvisorySyncError(ValueError):
    def __init__(self, code: str, summary: str) -> None:
        super().__init__(summary)
        self.code = code[:80]
        self.summary = summary[:240]


def _known_error(exc: Exception) -> tuple[str, str]:
    if isinstance(
        exc,
        (
            AdvisorySyncError,
            AdvisorySyncStoreError,
            BundleVerificationError,
            DownloadSecurityError,
            MirrorSecurityError,
            RegistryError,
            StagingSecurityError,
            KevValidationError,
        ),
    ):
        return exc.code, exc.summary
    if isinstance(exc, CatalogValidationError):
        return "catalog-invalid", "advisory catalog validation failed safely"
    return type(exc).__name__[:80], "advisory synchronization failed safely"


def _parse_retained_catalog(
    item: dict[str, Any],
    source: FeedSource | None,
) -> tuple[AdvisoryCatalog | KevCatalog, str]:
    data = bytes(item["catalog_bytes"])
    catalog, checksum = (
        parse_kev_catalog_bytes(data)
        if source is not None and source.adapter_type == "cisa-kev-v1"
        else parse_catalog_bytes(data)
    )
    if checksum != item["catalog_checksum"] or hashlib.sha256(data).hexdigest() != checksum:
        raise AdvisorySyncError("retained-catalog-digest-invalid", "retained catalog failed digest verification")
    return catalog, checksum


def _record_digest(record: Any) -> str:
    return hashlib.sha256(
        json.dumps(
            record.model_dump(mode="json"),
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()


def changed_record_ids(
    current: AdvisoryCatalog | KevCatalog,
    previous: AdvisoryCatalog | KevCatalog | None,
) -> list[str]:
    if isinstance(current, KevCatalog):
        if previous is not None and not isinstance(previous, KevCatalog):
            raise AdvisorySyncError("catalog-kind-mismatch", "retained catalog type changed unexpectedly")
        return changed_cves(current, previous)
    if isinstance(previous, KevCatalog):
        raise AdvisorySyncError("catalog-kind-mismatch", "retained catalog type changed unexpectedly")
    current_records = {record.id.casefold(): record for record in current.advisories}
    previous_records = {
        record.id.casefold(): record for record in (previous.advisories if previous else [])
    }
    changed = set(current_records) ^ set(previous_records)
    changed.update(
        key
        for key in set(current_records) & set(previous_records)
        if _record_digest(current_records[key]) != _record_digest(previous_records[key])
    )
    values = [
        (current_records.get(key) or previous_records[key]).id
        for key in sorted(changed)
    ]
    if len(values) > MAX_CHANGED_ADVISORIES:
        raise AdvisorySyncError("reevaluation-scope-too-large", "changed advisory set exceeds the targeted reevaluation limit")
    return values


SYNTHETIC_VERSION_PREFIXES = ("synthetic-lab:", "synthetic-demo-", "synthetic-native-software-", "synthetic-")
_SYNTHETIC_TEXT = re.compile(r"\b(synthetic|fictional|fixtures?|laborator(?:y|ies))\b", re.IGNORECASE)
_SYNTHETIC_PUBLISHER = re.compile(r"(synthetic|fixture|laborator|demo)", re.IGNORECASE)
_VENDOR_PROVENANCE = re.compile(r"\bImport profile [a-z0-9][a-z0-9-]{2,63};")
_FIXTURE_ROOTS = (
    Path(__file__).resolve().parents[1] / "catalogs",
    LOCAL_FIXTURE_ROOT,
)
ELIGIBILITY_CODE_PREFIX = "eligibility-"
# Records signed by the synthetic publishers cite the project's own test fixtures.
_FIXTURE_RECORD_HOST = "github.com"
_FIXTURE_RECORD_PREFIX = "/PKXLIVE/openassetwatch/blob/main/backend/tests/fixtures/"


def _cites_fixture_tree(url: str | None) -> bool:
    if not url:
        return False
    parsed = urlsplit(url)
    segments = parsed.path.split("/")[1:]
    return (
        parsed.scheme == "https"
        and parsed.hostname == _FIXTURE_RECORD_HOST
        and parsed.port is None
        and parsed.username is None
        and not parsed.query
        and not parsed.fragment
        and parsed.path.startswith(_FIXTURE_RECORD_PREFIX)
        and not any(segment in {"", ".", ".."} or "%" in segment for segment in segments)
    )


def _record_fixture_signal(catalog: AdvisoryCatalog) -> str | None:
    """Every signed record citing the project's fixture tree labels the content."""

    if catalog.advisories and all(_cites_fixture_tree(record.source_record_url) for record in catalog.advisories):
        return "record-fixture-source"
    return None


class OperationalEligibilityError(AdvisorySyncError):
    """Input that may not reach operational advisory state; it stays retained, never imported."""


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("utf-8")).hexdigest()


def _content_digest(record: Any) -> str:
    """Record content without its identifier, so a renamed fixture is still recognised."""

    value = record.model_dump(mode="json")
    value.pop("id", None)
    return _digest(value)


def _affected_digest(record: Any) -> str:
    """Only the affected entries, so a fixture with edited text is still recognised."""

    return _digest(record.model_dump(mode="json")["affected"])


def compute_fixture_fingerprints(roots: tuple[Path, ...]) -> dict[str, tuple[str, ...]]:
    """Fingerprints of every advisory fixture under ``roots``; used to review the embedded set."""

    found: dict[str, set[str]] = {name: set() for name in _FINGERPRINT_KINDS}
    for root in roots:
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*.json")):
            try:
                catalog, checksum = parse_catalog_bytes(path.read_bytes())
            except (CatalogValidationError, OSError, ValueError):
                continue
            found["catalog_checksums"].add(checksum)
            for record in catalog.advisories:
                found["record_identifiers"].add(record.id.casefold())
                found["record_digests"].add(_content_digest(record))
                found["affected_digests"].add(_affected_digest(record))
    return {name: tuple(sorted(values)) for name, values in found.items()}


_FINGERPRINT_KINDS = ("catalog_checksums", "record_identifiers", "record_digests", "affected_digests")
# Reviewed fingerprints of the repository's advisory fixtures. Embedded because the
# production image ships only app/; a test regenerates them from the fixtures.
REVIEWED_FIXTURE_FINGERPRINTS: dict[str, tuple[str, ...]] = {
    "catalog_checksums": (
        "3ea8e90c72d3eca4be5b9d7666065dd667ecc1d6e587e9a636602d62ad172f43",
        "6bc141f68f863393696ac2fbc8f6113884ae930eb4c2166099ac5d92a262e640",
        "a7a5ddfa779ce8c3a3778ce1ba8b9051357a2b13d324cd18ca4548a16f871e72",
    ),
    "record_identifiers": (
        "oaw-demo-2099-0001",
        "oaw-demo-2099-0002",
        "oaw-demo-2099-0003",
        "oaw-demo-2099-0004",
        "oaw-native-demo-2099-0001",
        "oaw-signed-demo-2099-0001",
    ),
    "record_digests": (
        "27faed62cbe543dba135ef4adfa4bc1dae1e8605eeffb2270e13a3f178018a6c",
        "3d8711ada4197524fd602158f8a584c12ec744c901c4baf6df6889d269aba7f0",
        "4f90a91ba91ad104173fe3ddfc212ccea108dc13d85e38bef136abb50d76b289",
        "63b7f7f015f93c90629cdc029fb3c3dcc5d9a7031550f432b5e157a530f79fe9",
        "abfa172c2fd2dedd4e7fed237dc710e0cda40b06d7db81eba610d99769616fcb",
        "c64c5ffb78917ef0845ce0702865c18ed80d17a4ee91ffb7d0f1cfbcc351e7fa",
    ),
    "affected_digests": (
        "158a2e21086f79fab98ea0c53d92c8cd33dcf65bc05022240aec942e39fe103b",
        "843f15874cd2fe8fb081209bda91016dce08f4bb78e60e73f427cede8440abf3",
        "908a99d067d738377824d508e5688662f00828c018ac57cf48346533d1172f6e",
        "be1baaab131f908793271dfdfa9c48690c19052431b2fed792afe5e3c7534151",
        "d6e1c42702f61168b855fc0bcfbdfef7a4b92fea9f4f7a15eca0bf46d35ea50a",
    ),
}


@lru_cache(maxsize=1)
def _fixture_fingerprints() -> dict[str, frozenset[str]]:
    """The embedded reviewed fingerprints plus any fixture files present at run time."""

    scanned = compute_fixture_fingerprints(_FIXTURE_ROOTS)
    return {
        name: frozenset(REVIEWED_FIXTURE_FINGERPRINTS[name]) | frozenset(scanned[name])
        for name in _FINGERPRINT_KINDS
    }


def _fixture_signal(catalog: AdvisoryCatalog, checksum: str, *, reviewed_only: bool = False) -> str | None:
    known = (
        {name: frozenset(REVIEWED_FIXTURE_FINGERPRINTS[name]) for name in _FINGERPRINT_KINDS}
        if reviewed_only
        else _fixture_fingerprints()
    )
    if checksum in known["catalog_checksums"]:
        return "fixture-catalog"
    for record in catalog.advisories:
        if (
            record.id.casefold() in known["record_identifiers"]
            or _content_digest(record) in known["record_digests"]
            or _affected_digest(record) in known["affected_digests"]
        ):
            return "fixture-record"
    return None


def content_signals(catalog: AdvisoryCatalog, *, checksum: str, reviewed_only: bool = False) -> list[str]:
    """Signs that the catalog content itself labels laboratory data.

    Unlike the source name, attribution or publisher, which configuration
    fixes, these come from the signed content alone. ``reviewed_only`` uses
    the embedded reviewed fixture fingerprints alone, so the answer cannot
    change with files that appear in a fixture directory at run time.
    """

    signals: list[str] = []
    if any(catalog.catalog_version.casefold().startswith(prefix) for prefix in SYNTHETIC_VERSION_PREFIXES):
        signals.append("catalog-version-marker")
    if any(_SYNTHETIC_TEXT.search(value or "") for value in (catalog.source.provenance, catalog.source.version)):
        signals.append("content-text-marker")
    if catalog.source.license.startswith("LicenseRef-Internal-Test"):
        signals.append("internal-test-license")
    fixture = _fixture_signal(catalog, checksum, reviewed_only=reviewed_only)
    if fixture:
        signals.append(fixture)
    record_marker = _record_fixture_signal(catalog)
    if record_marker:
        signals.append(record_marker)
    return signals


def synthetic_signals(
    catalog: AdvisoryCatalog | KevCatalog,
    *,
    checksum: str,
    bundle: VerifiedBundle,
    preview: dict[str, Any] | None,
) -> list[str]:
    """Every independent sign that signed input is laboratory data.

    A catalog version prefix alone is not trusted: source text, licence,
    attribution, the signing publisher, fixture content and an earlier vendor
    report each count on their own, so relabelling one of them is not enough.
    """

    signals: list[str] = []
    version = catalog.catalog_version.casefold()
    if any(version.startswith(prefix) for prefix in SYNTHETIC_VERSION_PREFIXES):
        signals.append("catalog-version-marker")
    if isinstance(catalog, KevCatalog):
        texts = [catalog.source.name, catalog.source.license_identifier, catalog.source.provenance]
        license_identifier = catalog.source.license_identifier
    else:
        texts = [catalog.source.name, catalog.source.provenance, catalog.source.version]
        license_identifier = catalog.source.license
    texts += [bundle.manifest.attribution, bundle.manifest.upstream_provenance.dataset_id]
    if any(_SYNTHETIC_TEXT.search(value or "") for value in texts):
        signals.append("source-text-marker")
    if license_identifier.startswith("LicenseRef-Internal-Test"):
        signals.append("internal-test-license")
    if _SYNTHETIC_PUBLISHER.search(f"{bundle.publisher.publisher_id} {bundle.publisher.publisher_name}"):
        signals.append("laboratory-publisher")
    if isinstance(catalog, AdvisoryCatalog):
        fixture = _fixture_signal(catalog, checksum)
        if fixture:
            signals.append(fixture)
        record_marker = _record_fixture_signal(catalog)
        if record_marker:
            signals.append(record_marker)
    report = (preview or {}).get("vendor_import")
    if isinstance(report, dict) and (
        report.get("input_class") != "licensed-vendor"
        or report.get("coverage_claim") == "synthetic-laboratory-not-coverage"
    ):
        signals.append("vendor-report-synthetic")
    return signals


def _vendor_shaped(catalog: AdvisoryCatalog | KevCatalog, preview: dict[str, Any] | None) -> bool:
    if isinstance(catalog, KevCatalog):
        return False
    return bool(
        _VENDOR_PROVENANCE.search(catalog.source.provenance)
        or isinstance((preview or {}).get("vendor_import"), dict)
    )


def assess_operational_eligibility(
    *,
    source: FeedSource,
    registry: ReviewedFeedRegistry,
    retained: dict[str, Any],
    mappings: Callable[[], ProductMappingCatalog | None] = load_configured_product_mappings,
) -> dict[str, Any]:
    """Prove that one retained catalog may reach operational advisory state.

    Every check uses only the immutable reviewed registry, the retained signed
    bytes and the configured mapping catalog. Unknown, contradictory,
    relabelled and synthetic input is refused; only allowlisted laboratory
    sources accept synthetic input, and they accept nothing else.
    """

    def refuse(code: str, summary: str) -> OperationalEligibilityError:
        return OperationalEligibilityError(ELIGIBILITY_CODE_PREFIX + code, summary)

    if str(retained.get("source_id")) != source.source_id:
        raise refuse("source-mismatch", "retained catalog belongs to another source")
    try:
        bundle = verify_retained_bundle(
            manifest_bytes=bytes(retained["manifest_bytes"]),
            signature_bytes=bytes(retained["signature_bytes"]),
            payload_bytes=bytes(retained["payload_bytes"]),
            source=source,
            registry=registry,
        )
    except (BundleVerificationError, KeyError, TypeError, ValueError) as exc:
        code = getattr(exc, "code", "retained-bundle-invalid")
        raise refuse("unsigned-or-altered", f"retained signed bundle failed verification ({code})") from exc
    data = bytes(retained["catalog_bytes"])
    if (
        hashlib.sha256(data).hexdigest() != retained.get("catalog_checksum")
        or bundle.catalog_checksum != retained.get("catalog_checksum")
        or bundle.catalog_bytes != data
        or bundle.manifest_digest != retained.get("manifest_digest")
        or bundle.payload_digest != retained.get("payload_digest")
        or bundle.manifest.catalog_version != retained.get("catalog_version")
        or bundle.manifest.catalog_sequence != int(retained.get("catalog_sequence") or 0)
        or bundle.manifest.publisher_key_id != retained.get("publisher_key_id")
        or bundle.manifest.license_identifier != retained.get("license_identifier")
    ):
        raise refuse("revision-identity-mismatch", "retained catalog identity disagrees with its signed bytes")
    catalog = bundle.catalog
    preview = retained.get("preview") if isinstance(retained.get("preview"), dict) else None
    signals = synthetic_signals(catalog, checksum=bundle.catalog_checksum, bundle=bundle, preview=preview)
    laboratory = is_laboratory_source(source)
    vendor = _vendor_shaped(catalog, preview)
    if laboratory:
        # The laboratory source name and publisher are configuration: the content must label itself.
        if isinstance(catalog, KevCatalog) or not content_signals(catalog, checksum=bundle.catalog_checksum):
            raise refuse("laboratory-input-unmarked", "a laboratory source accepts only labelled synthetic input")
        input_class = "synthetic-laboratory"
    elif signals:
        raise refuse("synthetic-input", "synthetic or fixture input cannot reach operational advisory state")
    elif vendor != (source.vendor_import is not None):
        raise refuse(
            "vendor-binding-contradictory",
            "vendor import input and the source's reviewed vendor binding disagree",
        )
    else:
        input_class = "licensed-vendor" if vendor else "reviewed-catalog"
    admission: dict[str, Any] = {
        "schema": "oaw.operational-eligibility.v1",
        "source_class": "laboratory" if laboratory else "operational",
        "input_class": input_class,
        "signals": signals,
        "catalog_id": retained.get("catalog_id"),
        "catalog_checksum": bundle.catalog_checksum,
        "manifest_digest": bundle.manifest_digest,
        "catalog_sequence": bundle.manifest.catalog_sequence,
        "publisher_key_id": bundle.manifest.publisher_key_id,
        "license_identifier": bundle.manifest.license_identifier,
    }
    if input_class == "licensed-vendor":
        try:
            profile = parse_bound_profile(source)
            configured = mappings()
            binding = source.vendor_import
            assert binding is not None
            if (
                configured is None
                or configured.catalog_version != binding.mapping_catalog_version
                or configured.checksum != binding.mapping_catalog_sha256
            ):
                raise VendorImportError("mapping-revision-mismatch", "configured product mappings are not the pinned revision")
            if profile.input_class != "licensed-vendor":
                raise VendorImportError("synthetic-input", "pinned profile is not a licensed vendor import")
            if profile.license_review != "approved":
                raise VendorImportError("license-review-required", "pinned profile licence review is not approved")
            if catalog.source.license not in profile.accepted_licenses or catalog.source.name != profile.source_name:
                raise VendorImportError("license-not-accepted", "signed catalog licence or source is outside the pinned profile")
            records = verify_vendor_catalog(catalog, profile=profile, mappings=configured)
        except VendorImportError as exc:
            code = exc.code if exc.code.startswith(ELIGIBILITY_CODE_PREFIX) else ELIGIBILITY_CODE_PREFIX + exc.code
            raise OperationalEligibilityError(code, exc.summary) from exc
        admission["vendor"] = {
            "profile_id": profile.profile_id,
            "profile_sha256": binding.profile_sha256,
            "mapping_catalog_version": binding.mapping_catalog_version,
            "mapping_catalog_sha256": binding.mapping_catalog_sha256,
            "records": records,
        }
    recorded = (preview or {}).get("operational_eligibility")
    if isinstance(recorded, dict) and recorded.get("status") == "refused":
        raise refuse("preview-refused", "the reviewed preview refused this input")
    if isinstance(recorded, dict) and (
        recorded.get("input_class") != admission["input_class"]
        or recorded.get("source_class") != admission["source_class"]
    ):
        raise refuse("relabelled", "input classification changed after its preview")
    return admission


def eligibility_summary(admission: dict[str, Any]) -> dict[str, Any]:
    """The public, bounded part of an admission recorded with a preview."""

    vendor = admission.get("vendor")
    return {
        "schema": admission["schema"],
        "source_class": admission["source_class"],
        "input_class": admission["input_class"],
        "signals": list(admission["signals"])[:16],
        **(
            {
                "vendor_profile_id": vendor["profile_id"],
                "vendor_profile_sha256": vendor["profile_sha256"],
                "mapping_catalog_sha256": vendor["mapping_catalog_sha256"],
            }
            if isinstance(vendor, dict)
            else {}
        ),
    }


def _accepted_vendor_history(
    connection: Any,
    *,
    source: FeedSource,
    registry: ReviewedFeedRegistry,
    profile_records: Callable[[AdvisoryCatalog], list[dict[str, Any]]],
    exclude_catalog_id: str | None,
) -> tuple[list[list[dict[str, Any]]], list[tuple[str, str]]]:
    """Every catalog this source ever activated, re-derived from its retained bytes, under the lock."""

    rows = connection.execute(
        text(
            """
            SELECT catalog_id, catalog_bytes, catalog_checksum
            FROM advisory_feed_catalogs
            WHERE source_id = :source_id AND activation_count > 0
            ORDER BY catalog_sequence
            """
        ),
        {"source_id": source.source_id},
    ).mappings().all()
    history: list[list[dict[str, Any]]] = []
    revisions: list[tuple[str, str]] = []
    for row in rows:
        if row["catalog_id"] == exclude_catalog_id:
            continue
        data = bytes(row["catalog_bytes"])
        try:
            catalog, checksum = parse_catalog_bytes(data)
        except CatalogValidationError as exc:
            raise OperationalEligibilityError(
                "eligibility-history-unverifiable", "accepted vendor history cannot be re-derived"
            ) from exc
        if checksum != row["catalog_checksum"] or hashlib.sha256(data).hexdigest() != checksum:
            raise OperationalEligibilityError(
                "eligibility-history-unverifiable", "accepted vendor history failed digest verification"
            )
        try:
            history.append(profile_records(catalog))
        except VendorImportError as exc:
            raise OperationalEligibilityError(
                "eligibility-history-unverifiable", "accepted vendor history no longer verifies against the pinned profile"
            ) from exc
        revisions.append((catalog.source.version, checksum))
    return history, revisions


def _foreign_record_ids(connection: Any, *, catalog_source: str, record_ids: list[str]) -> set[str]:
    if not record_ids:
        return set()
    rows = connection.execute(
        text(
            """
            SELECT DISTINCT LOWER(source_record_id)
            FROM advisories
            WHERE LOWER(source_record_id) IN :ids AND LOWER(source) <> LOWER(:source)
            """
        ).bindparams(bindparam("ids", expanding=True)),
        {"ids": [value.casefold() for value in record_ids], "source": catalog_source},
    ).scalars().all()
    return {str(value) for value in rows}


class AdvisorySyncService:
    def __init__(
        self,
        *,
        registry: ReviewedFeedRegistry | None = None,
        store: SqlAdvisorySyncStore | None = None,
        downloader: AdvisoryDownloader | None = None,
        staging: PrivateStagingArea | None = None,
        evaluator: Callable[..., Any] = evaluate_vulnerabilities,
        finding_obligations: Callable[..., Any] = record_finding_obligations,
        advisory_store: SqlAdvisoryStore | None = None,
        clock: Callable[[], float] = time.monotonic,
        now: Callable[[], datetime] | None = None,
        fixture_root: Path = LOCAL_FIXTURE_ROOT,
        mappings: Callable[[], ProductMappingCatalog | None] = load_configured_product_mappings,
    ) -> None:
        self.registry = registry or load_reviewed_feed_registry()
        self.store = store or SqlAdvisorySyncStore()
        self.downloader = downloader or AdvisoryDownloader()
        self.staging = staging or PrivateStagingArea()
        self.evaluator = evaluator
        self.finding_obligations = finding_obligations
        self.advisory_store = advisory_store or SqlAdvisoryStore()
        self.clock = clock
        self.now = now or (lambda: datetime.now(timezone.utc))
        self.fixture_root = fixture_root.absolute()
        self.mappings = mappings

    def list_sources(self) -> list[dict[str, Any]]:
        result = []
        for source in self.registry.sources_public():
            result.append({**source, **self.store.source_status(str(source["source_id"]))})
        return result

    def source_status(self, source_id: str) -> dict[str, Any]:
        source = self.registry.source(source_id, require_enabled=False)
        public = next(item for item in self.registry.sources_public() if item["source_id"] == source_id)
        return {**public, **self.store.source_status(source.source_id)}

    def request_sync(self, *, source_id: str, requested_by: str) -> dict[str, Any]:
        source = self.registry.source(source_id)
        if source.retrieval_mode == "local-only":
            raise AdvisorySyncError("local-only", "this source accepts signed local bundles only")
        return self.store.create_run(
            source_id=source.source_id,
            requested_by=requested_by,
            request_mode="remote-sync",
            minimum_interval_seconds=source.limits.minimum_sync_interval_seconds,
            now=self.now(),
        )

    def request_local_bundle(self, *, source_id: str, requested_by: str) -> dict[str, Any]:
        source = self.registry.source(source_id)
        return self.store.create_run(
            source_id=source.source_id,
            requested_by=requested_by,
            request_mode="local-reviewed-bundle",
            minimum_interval_seconds=source.limits.minimum_sync_interval_seconds,
            now=self.now(),
        )

    def _deadline_check(self, started: float, source: FeedSource) -> None:
        if self.clock() - started > source.limits.total_timeout_seconds:
            raise AdvisorySyncError("sync-timeout", "advisory synchronization exceeded the configured total timeout")

    def _deadline_remaining(self, started: float, source: FeedSource) -> float:
        remaining = source.limits.total_timeout_seconds - (self.clock() - started)
        if remaining <= 0:
            raise AdvisorySyncError("sync-timeout", "advisory synchronization exceeded the configured total timeout")
        return remaining

    def execute_remote_run(self, run_id: str) -> dict[str, Any]:
        run = self.store.get_run(run_id)
        if run["request_mode"] != "remote-sync":
            raise AdvisorySyncError("request-mode-invalid", "run is not a remote synchronization request")
        source = self.registry.source(str(run["source_id"]))
        if source.retrieval_mode == "local-only":
            raise AdvisorySyncError("local-only", "this source accepts signed local bundles only")
        started = self.clock()
        run_directory: Path | None = None
        try:
            self.store.transition(
                run_id,
                expected_states=("created",),
                state="downloading",
                values={"started_at": self.now()},
                now=self.now(),
            )
            run_directory = self.staging.create_run_directory(run_id)
            mirror_entry: MirrorCatalogEntry | None = None
            if source.retrieval_mode == "signed-mirror-index":
                index = self.downloader.fetch(
                    source,
                    "index",
                    total_timeout_seconds=self._deadline_remaining(started, source),
                )
                index_signature = self.downloader.fetch(
                    source,
                    "index_signature",
                    total_timeout_seconds=self._deadline_remaining(started, source),
                )
                verified_index = verify_mirror_index(
                    index_bytes=index.body,
                    signature_bytes=index_signature.body,
                    source=source,
                    registry=self.registry,
                    now=self.now(),
                )
                mirror_entry = verified_index.index.latest
                manifest = self.downloader.fetch_mirror_artifact(
                    source,
                    "manifest",
                    mirror_entry.manifest_path,
                    total_timeout_seconds=self._deadline_remaining(started, source),
                )
                signature = self.downloader.fetch_mirror_artifact(
                    source,
                    "signature",
                    mirror_entry.signature_path,
                    total_timeout_seconds=self._deadline_remaining(started, source),
                )
                verify_mirror_artifact(mirror_entry, "manifest", manifest.body)
                verify_mirror_artifact(mirror_entry, "signature", signature.body)
            else:
                manifest = self.downloader.fetch(
                    source,
                    "manifest",
                    total_timeout_seconds=self._deadline_remaining(started, source),
                )
                signature = self.downloader.fetch(
                    source,
                    "signature",
                    total_timeout_seconds=self._deadline_remaining(started, source),
                )
            self._deadline_check(started, source)
            self.store.transition(run_id, expected_states=("downloading",), state="downloaded", now=self.now())
            self.store.transition(run_id, expected_states=("downloaded",), state="verifying", now=self.now())
            # Authenticate exact manifest bytes before retrieving the larger payload.
            verify_manifest(
                manifest_bytes=manifest.body,
                signature_bytes=signature.body,
                source=source,
                registry=self.registry,
                now=self.now(),
            )
            if mirror_entry is not None:
                payload = self.downloader.fetch_mirror_artifact(
                    source,
                    "payload",
                    mirror_entry.payload_path,
                    total_timeout_seconds=self._deadline_remaining(started, source),
                )
                verify_mirror_artifact(mirror_entry, "payload", payload.body)
            else:
                payload = self.downloader.fetch(
                    source,
                    "payload",
                    total_timeout_seconds=self._deadline_remaining(started, source),
                )
            self._deadline_check(started, source)
            return self._verify_and_retain(
                run_id=run_id,
                source=source,
                run_directory=run_directory,
                manifest_bytes=manifest.body,
                signature_bytes=signature.body,
                payload_bytes=payload.body,
                mirror_entry=mirror_entry,
            )
        except Exception as exc:
            code, summary = _known_error(exc)
            self.store.fail_run(run_id, code=code, summary=summary, now=self.now())
            raise AdvisorySyncError(code, summary) from exc
        finally:
            if run_directory is not None and run_directory.exists():
                try:
                    self.staging.cleanup(run_directory)
                except StagingSecurityError as cleanup_exc:
                    LOGGER.error("advisory staging cleanup failed safely: %s", cleanup_exc.code)

    def _fixture_directory(self, source: FeedSource) -> Path:
        candidate = self.fixture_root / source.source_id
        try:
            candidate.relative_to(self.fixture_root)
            info = candidate.lstat()
        except (ValueError, OSError) as exc:
            raise AdvisorySyncError("local-bundle-unavailable", "reviewed local signed bundle is unavailable") from exc
        if not stat.S_ISDIR(info.st_mode):
            raise AdvisorySyncError("local-bundle-unsafe", "reviewed local bundle path is not a directory")
        return candidate

    def execute_local_run(self, run_id: str) -> dict[str, Any]:
        run = self.store.get_run(run_id)
        if run["request_mode"] != "local-reviewed-bundle":
            raise AdvisorySyncError("request-mode-invalid", "run is not a reviewed local bundle request")
        source = self.registry.source(str(run["source_id"]))
        started = self.clock()
        run_directory: Path | None = None
        try:
            self.store.transition(
                run_id,
                expected_states=("created",),
                state="downloading",
                values={"started_at": self.now()},
                now=self.now(),
            )
            fixture = self._fixture_directory(source)
            manifest_bytes = read_single_link_file(
                fixture / "manifest.json",
                maximum_bytes=source.limits.maximum_manifest_bytes,
            )
            signature_bytes = read_single_link_file(
                fixture / "manifest.ed25519",
                maximum_bytes=source.limits.maximum_signature_bytes,
            )
            self._deadline_check(started, source)
            self.store.transition(run_id, expected_states=("downloading",), state="downloaded", now=self.now())
            self.store.transition(run_id, expected_states=("downloaded",), state="verifying", now=self.now())
            verify_manifest(
                manifest_bytes=manifest_bytes,
                signature_bytes=signature_bytes,
                source=source,
                registry=self.registry,
                now=self.now(),
            )
            payload_bytes = read_single_link_file(
                fixture / source.expected_payload_name,
                maximum_bytes=source.limits.maximum_compressed_bytes,
            )
            self._deadline_check(started, source)
            run_directory = self.staging.create_run_directory(run_id)
            return self._verify_and_retain(
                run_id=run_id,
                source=source,
                run_directory=run_directory,
                manifest_bytes=manifest_bytes,
                signature_bytes=signature_bytes,
                payload_bytes=payload_bytes,
            )
        except Exception as exc:
            code, summary = _known_error(exc)
            self.store.fail_run(run_id, code=code, summary=summary, now=self.now())
            raise AdvisorySyncError(code, summary) from exc
        finally:
            if run_directory is not None and run_directory.exists():
                try:
                    self.staging.cleanup(run_directory)
                except StagingSecurityError as cleanup_exc:
                    LOGGER.error("advisory staging cleanup failed safely: %s", cleanup_exc.code)

    def _verify_and_retain(
        self,
        *,
        run_id: str,
        source: FeedSource,
        run_directory: Path,
        manifest_bytes: bytes,
        signature_bytes: bytes,
        payload_bytes: bytes,
        mirror_entry: MirrorCatalogEntry | None = None,
    ) -> dict[str, Any]:
        self.staging.write_artifact(run_directory, "manifest.json", manifest_bytes)
        self.staging.write_artifact(run_directory, "manifest.ed25519", signature_bytes)
        self.staging.write_artifact(run_directory, "payload.bin", payload_bytes)
        bundle = verify_bundle(
            manifest_bytes=manifest_bytes,
            signature_bytes=signature_bytes,
            payload_bytes=payload_bytes,
            source=source,
            registry=self.registry,
            now=self.now(),
        )
        if mirror_entry is not None:
            verify_bundle_against_mirror_entry(bundle, mirror_entry)
        adapter = ADAPTERS.get(source.adapter_type)
        if adapter is None or adapter.adapter_version != source.adapter_version:
            raise AdvisorySyncError("adapter-unavailable", "reviewed source adapter is unavailable")
        catalog_bytes = adapter.catalog_bytes(bundle)
        previous_item = self.store.active_catalog(source.source_id, include_bytes=True)
        previous_catalog = _parse_retained_catalog(previous_item, source)[0] if previous_item else None
        if isinstance(bundle.catalog, KevCatalog):
            if previous_catalog is not None and not isinstance(previous_catalog, KevCatalog):
                raise AdvisorySyncError("catalog-kind-mismatch", "retained catalog type changed unexpectedly")
            preview = {
                **preview_kev_catalog(bundle.catalog, previous_catalog),
                "source_id": source.source_id,
                "publisher_key_id": bundle.manifest.publisher_key_id,
                "signature_status": "verified",
                "license_identifier": bundle.manifest.license_identifier,
                "license_status": "approved",
                "attribution_status": "present",
                "payload_digest": bundle.payload_digest,
                "catalog_sequence": bundle.manifest.catalog_sequence,
                "created_at": bundle.manifest.created_at,
                "expires_at": bundle.manifest.expires_at,
            }
            record_count = len(bundle.catalog.records)
            aliases = 0
            references = 0
        else:
            if previous_catalog is not None and not isinstance(previous_catalog, AdvisoryCatalog):
                raise AdvisorySyncError("catalog-kind-mismatch", "retained catalog type changed unexpectedly")
            preview = preview_bundle(bundle, previous_catalog=previous_catalog, now=self.now()).as_dict()
            record_count = len(bundle.catalog.advisories)
            aliases = sum(len(record.aliases) for record in bundle.catalog.advisories)
            references = sum(len(record.references) for record in bundle.catalog.advisories)
        try:
            admission = assess_operational_eligibility(
                source=source,
                registry=self.registry,
                retained={
                    "source_id": source.source_id,
                    "manifest_bytes": bundle.manifest_bytes,
                    "signature_bytes": bundle.signature,
                    "payload_bytes": bundle.payload_bytes,
                    "catalog_bytes": catalog_bytes,
                    "catalog_checksum": bundle.catalog_checksum,
                    "manifest_digest": bundle.manifest_digest,
                    "payload_digest": bundle.payload_digest,
                    "catalog_version": bundle.manifest.catalog_version,
                    "catalog_sequence": bundle.manifest.catalog_sequence,
                    "publisher_key_id": bundle.manifest.publisher_key_id,
                    "license_identifier": bundle.manifest.license_identifier,
                    "preview": preview,
                },
                mappings=self.mappings,
            )
            if admission["source_class"] == "laboratory" and self._database_operational():
                raise OperationalEligibilityError(LABORATORY_ISOLATED_CODE, LABORATORY_ISOLATED_SUMMARY)
            preview["operational_eligibility"] = {"status": "eligible", **eligibility_summary(admission)}
        except OperationalEligibilityError as exc:
            # Retained for review as evidence; activation refuses it.
            preview["operational_eligibility"] = {"status": "refused", "code": exc.code, "summary": exc.summary}
        # Remove private staging before making the verified run available for approval.
        self.staging.cleanup(run_directory)
        self.store.save_verified_bundle(
            run_id=run_id,
            source_id=source.source_id,
            catalog_version=bundle.manifest.catalog_version,
            catalog_sequence=bundle.manifest.catalog_sequence,
            manifest_digest=bundle.manifest_digest,
            payload_digest=bundle.payload_digest,
            catalog_checksum=bundle.catalog_checksum,
            publisher_key_id=bundle.manifest.publisher_key_id,
            license_identifier=bundle.manifest.license_identifier,
            attribution=bundle.manifest.attribution,
            provenance=bundle.manifest.upstream_provenance.model_dump(mode="json"),
            manifest_created_at=bundle.manifest.created_at,
            manifest_expires_at=bundle.manifest.expires_at,
            manifest_bytes=bundle.manifest_bytes,
            signature_bytes=bundle.signature,
            payload_bytes=bundle.payload_bytes,
            catalog_bytes=catalog_bytes,
            preview=preview,
            advisory_count=record_count,
            alias_count=aliases,
            reference_count=references,
            now=self.now(),
        )
        return self.store.get_run(run_id, include_preview=True)

    def approve(self, run_id: str, *, actor: str) -> dict[str, Any]:
        return self.store.approve(run_id, actor=actor, now=self.now())

    def reject(self, run_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        return self.store.reject(run_id, actor=actor, reason=reason, now=self.now())

    def _database_operational(self) -> bool:
        """Advisory only (no lock): the locked importer decides again before any write."""

        if type(self.advisory_store) is not SqlAdvisoryStore:
            return False
        with self.advisory_store._engine().begin() as connection:
            return advisory_evaluation_scope(connection).operational

    def _publisher_allows_activation(self, source: FeedSource, key_id: str, *, rollback: bool) -> None:
        try:
            key = self.registry.publisher_key(key_id)
        except RegistryError as exc:
            raise AdvisorySyncError(exc.code, exc.summary) from exc
        if key_id not in source.trusted_publisher_key_ids:
            raise AdvisorySyncError("publisher-substitution", "retained catalog publisher is no longer approved for this source")
        if key.status == "revoked":
            raise AdvisorySyncError("publisher-key-revoked", "catalog publisher key has been revoked")
        if not rollback and key.status != "active":
            raise AdvisorySyncError("publisher-key-retired", "retired publisher keys cannot activate a new remote catalog")
        current = self.now()
        if not rollback and key.not_after and current >= key.not_after:
            raise AdvisorySyncError("publisher-key-expired", "catalog publisher key expired before activation")

    def _supports_admitted_import(self, method: Callable[..., Any]) -> bool:
        """Fail closed: gate any store that declares itself operational or could forward an importer."""

        if getattr(self.store, "admits_operational_imports", False) is True:
            return True
        parameters = inspect.signature(method).parameters.values()
        return any(
            parameter.name == "catalog_importer" or parameter.kind is inspect.Parameter.VAR_KEYWORD
            for parameter in parameters
        )

    def activate(self, run_id: str, *, actor: str) -> dict[str, Any]:
        retained = self.store.catalog_for_run(run_id, include_bytes=True)
        source = self.registry.source(str(retained["source_id"]))
        self._publisher_allows_activation(source, str(retained["publisher_key_id"]), rollback=False)
        catalog, checksum = _parse_retained_catalog(retained, source)
        arguments: dict[str, Any] = {
            "catalog": catalog,
            "catalog_checksum": checksum,
            "actor": actor,
            "now": self.now(),
        }
        # Only a store that accepts the admitted importer writes advisory state;
        # the SQL store refuses every import without it.
        operational = self._supports_admitted_import(self.store.activate_run)
        admission: dict[str, Any] | None = None
        try:
            if operational:
                admission = assess_operational_eligibility(
                    source=source, registry=self.registry, retained=retained, mappings=self.mappings
                )
                arguments["catalog_importer"] = self._admitted_importer(
                    source=source, retained=retained, admission=admission, rollback=False
                )
            result = self.store.activate_run(run_id, **arguments)
        except OperationalEligibilityError as exc:
            # Quarantine: the retained bytes stay as evidence and the run ends; nothing is imported.
            self.store.fail_run(run_id, code=exc.code, summary=exc.summary, now=self.now())
            raise
        result["operational_eligibility"] = (
            eligibility_summary(admission) if admission is not None else {"status": "not-assessed-non-operational-store"}
        )
        result["reevaluation"] = self._reevaluate_activation(result, actor=actor)
        return result

    def rollback(self, catalog_id: str, *, actor: str) -> dict[str, Any]:
        retained = self.store.get_catalog(catalog_id, include_bytes=True)
        source = self.registry.source(str(retained["source_id"]))
        self._publisher_allows_activation(source, str(retained["publisher_key_id"]), rollback=True)
        catalog, checksum = _parse_retained_catalog(retained, source)
        arguments: dict[str, Any] = {
            "catalog": catalog,
            "catalog_checksum": checksum,
            "actor": actor,
            "cooldown_seconds": source.limits.control_action_cooldown_seconds,
            "now": self.now(),
        }
        admission: dict[str, Any] | None = None
        if self._supports_admitted_import(self.store.rollback_catalog):
            # A retained legacy row that cannot be proven stays retained and is never re-imported.
            admission = assess_operational_eligibility(
                source=source, registry=self.registry, retained=retained, mappings=self.mappings
            )
            arguments["catalog_importer"] = self._admitted_importer(
                source=source, retained=retained, admission=admission, rollback=True
            )
        result = self.store.rollback_catalog(catalog_id, **arguments)
        result["operational_eligibility"] = (
            eligibility_summary(admission) if admission is not None else {"status": "not-assessed-non-operational-store"}
        )
        result["reevaluation"] = self._reevaluate_activation(result, actor=actor)
        return result

    def _admitted_importer(
        self,
        *,
        source: FeedSource,
        retained: dict[str, Any],
        admission: dict[str, Any],
        rollback: bool,
    ) -> Callable[..., dict[str, Any]]:
        """The only importer that writes operational advisory state.

        Called by the store inside the activation transaction, after the
        activation lock and the row lock: it proves the locked row again,
        checks vendor history loaded under the same lock, and only then
        imports. Any refusal rolls the whole transition back.
        """

        base = self._catalog_importer(source=source, retained=retained)
        catalog_id = str(retained["catalog_id"])

        def importer(connection: Any, *, catalog: Any, checksum: str, imported_at: datetime, reactivate_existing: bool) -> dict[str, Any]:
            row = connection.execute(
                text("SELECT * FROM advisory_feed_catalogs WHERE catalog_id = :catalog_id AND source_id = :source_id FOR UPDATE"),
                {"catalog_id": catalog_id, "source_id": source.source_id},
            ).mappings().one_or_none()
            if row is None:
                raise OperationalEligibilityError("eligibility-retained-catalog-missing", "retained catalog is not available under the lock")
            locked = assess_operational_eligibility(
                source=source,
                registry=self.registry,
                retained=_project_catalog(row, include_bytes=True),
                mappings=self.mappings,
            )
            if eligibility_summary(locked) != eligibility_summary(admission) or checksum != admission["catalog_checksum"] or locked["catalog_checksum"] != checksum:
                raise OperationalEligibilityError("eligibility-changed-under-lock", "input proof changed before it could be committed")
            # Laboratory content enters only a laboratory database (activation and rollback alike).
            if locked["source_class"] == "laboratory" and laboratory_write_refused(connection):
                raise OperationalEligibilityError(LABORATORY_ISOLATED_CODE, LABORATORY_ISOLATED_SUMMARY)
            vendor = locked.get("vendor")
            lineage = None
            if isinstance(vendor, dict):
                profile = parse_bound_profile(source)
                configured = self.mappings()
                # A second configuration read: never re-derive history under any
                # mapping revision other than the exact one the admission proved.
                if (
                    configured is None
                    or configured.catalog_version != vendor["mapping_catalog_version"]
                    or configured.checksum != vendor["mapping_catalog_sha256"]
                ):
                    raise OperationalEligibilityError(
                        "eligibility-mapping-revision-mismatch",
                        "product mappings changed during vendor history validation",
                    )
                try:
                    # Collisions with other sources and source-revision equivocation are
                    # re-checked on rollback too; record-level order is checked forward only,
                    # because a rollback deliberately restores an older accepted catalog.
                    foreign = _foreign_record_ids(
                        connection,
                        catalog_source=catalog.source.name,
                        record_ids=[item["advisory_id"] for item in vendor["records"]],
                    )
                    if foreign:
                        raise VendorImportError("advisory-id-collision", "advisory identifier is already published by another source")
                    history, revisions = _accepted_vendor_history(
                        connection,
                        source=source,
                        registry=self.registry,
                        profile_records=lambda item: verify_vendor_catalog(item, profile=profile, mappings=configured),
                        exclude_catalog_id=catalog_id,
                    )
                    check_source_revision(catalog.source.version, checksum, revisions)
                    if rollback:
                        check_vendor_identifiers(vendor["records"], history, foreign_ids=foreign)
                    else:
                        lineage = check_vendor_history(vendor["records"], history, foreign_ids=foreign)
                except VendorImportError as exc:
                    raise OperationalEligibilityError(ELIGIBILITY_CODE_PREFIX + exc.code, exc.summary) from exc
            result = base(
                connection,
                catalog=catalog,
                checksum=checksum,
                imported_at=imported_at,
                reactivate_existing=reactivate_existing,
            )
            result = dict(result)
            result["operational_eligibility"] = eligibility_summary(locked)
            if lineage is not None:
                result["vendor_lineage"] = lineage
            return result

        return importer

    def _catalog_importer(
        self,
        *,
        source: FeedSource,
        retained: dict[str, Any],
    ) -> Callable[..., dict[str, Any]]:
        if source.adapter_type != "cisa-kev-v1":
            return import_catalog

        def importer(
            connection: Any,
            *,
            catalog: KevCatalog,
            checksum: str,
            imported_at: datetime,
            reactivate_existing: bool,
        ) -> dict[str, Any]:
            provenance = retained.get("provenance")
            if not isinstance(provenance, dict):
                provenance = {}
            return import_kev_catalog(
                connection,
                catalog=catalog,
                checksum=checksum,
                imported_at=imported_at,
                reactivate_existing=reactivate_existing,
                catalog_sequence=int(retained.get("catalog_sequence") or 0) or None,
                source_digest=str(provenance.get("dataset_id") or retained.get("payload_digest") or checksum).rsplit(":", 1)[-1],
                provenance={"manifest": provenance, "source": catalog.source.model_dump(mode="json")},
            )

        return importer

    def retry_reevaluation(self, activation_id: str, *, actor: str) -> dict[str, Any]:
        activation = self.store.get_activation(activation_id)
        if activation["reevaluation_status"] != "failed":
            raise AdvisorySyncError("reevaluation-state-conflict", "only a failed catalog reevaluation can be retried")
        result = {
            **activation,
            "preview": self.store.get_catalog(str(activation["catalog_id"]))["preview"],
        }
        result["reevaluation"] = self._reevaluate_activation(result, actor=actor)
        return result

    def _reevaluate_activation(self, activation: dict[str, Any], *, actor: str) -> dict[str, Any]:
        activation_id = str(activation["activation_id"])
        run_ids: list[str] = []
        failure_impact: dict[str, Any] = {}
        try:
            self.store.mark_reevaluation(activation_id, status="running")
            current_item = self.store.get_catalog(str(activation["catalog_id"]), include_bytes=True)
            source = (
                self.registry.source(str(current_item["source_id"]), require_enabled=False)
                if getattr(self, "registry", None) is not None and current_item.get("source_id")
                else None
            )
            current_catalog, _ = _parse_retained_catalog(current_item, source)
            previous_catalog = None
            if activation.get("previous_catalog_id"):
                previous_item = self.store.get_catalog(str(activation["previous_catalog_id"]), include_bytes=True)
                previous_catalog, _ = _parse_retained_catalog(previous_item, source)
            if isinstance(current_catalog, KevCatalog):
                import_result = activation.get("import") if isinstance(activation.get("import"), dict) else {}
                persisted_impact = (
                    activation.get("impact")
                    if isinstance(activation.get("impact"), dict)
                    else {}
                )
                site_ids = [
                    str(value)
                    for value in (
                        import_result.get("affected_site_ids")
                        or persisted_impact.get("affected_site_ids")
                        or []
                    )[:10_000]
                ]
                details = {
                    "trigger_type": f"kev-catalog-{activation['action']}",
                    "changed_cve_count": int(
                        import_result.get("changed_cve_count")
                        or persisted_impact.get("changed_cve_count")
                        or 0
                    ),
                    "correlation_count": int(
                        import_result.get("correlation_count")
                        or persisted_impact.get("correlation_count")
                        or 0
                    ),
                    "priority_factor_count": int(
                        import_result.get("priority_factor_count")
                        or persisted_impact.get("priority_factor_count")
                        or 0
                    ),
                    "site_count": len(site_ids),
                    "affected_site_ids": site_ids,
                }
                failure_impact = details
                for site_id in site_ids:
                    evaluation = evaluate_findings(
                        trigger_type=f"kev-catalog-{activation['action']}",
                        requested_by=actor,
                        site_id=site_id,
                        rule_ids=("vulnerable-component",),
                    )
                    run_ids.append(str(evaluation.run_id))
                self.store.mark_reevaluation(
                    activation_id,
                    status="completed",
                    run_ids=run_ids,
                    impact=details,
                )
                return {"status": "completed", "run_ids": run_ids, "details": details}
            record_ids = changed_record_ids(current_catalog, previous_catalog)
            server_ids = [
                advisory_id_for(
                    source=current_catalog.source.name,
                    source_record_id=record_id,
                )
                for record_id in record_ids
            ]
            if server_ids:
                chunks = [
                    server_ids[index : index + MAX_TARGETED_ADVISORIES]
                    for index in range(0, len(server_ids), MAX_TARGETED_ADVISORIES)
                ]
                details = {
                    "trigger_type": f"advisory-catalog-{activation['action']}",
                    "component_count": 0,
                    "advisory_count": 0,
                    "candidate_count": 0,
                    "affected_count": 0,
                    "changed_count": 0,
                    "chunk_count": len(chunks),
                }
                for index, chunk in enumerate(chunks):
                    final_chunk = index == len(chunks) - 1
                    advisory_rows = self.advisory_store.list_advisories_for_matching(
                        advisory_ids=chunk,
                        # An activated advisory left without entries is still
                        # evaluated, against the revision that has none.
                        revision_heads_for=chunk,
                        limit=200_001,
                    )
                    evaluation = self.evaluator(
                        trigger_type=f"advisory-catalog-{activation['action']}",
                        requested_by=actor,
                        advisory_rows=advisory_rows,
                        reconcile_advisory_ids=chunk,
                        update_findings=final_chunk,
                        raise_finding_errors=final_chunk,
                        # The final chunk evaluates the findings of the pairs
                        # every chunk of this activation decided.
                        **(
                            {"finding_obligation_run_ids": tuple(run_ids)}
                            if final_chunk and run_ids
                            else {}
                        ),
                    )
                    run_ids.append(str(evaluation.run_id))
                    chunk_details = evaluation.as_dict()
                    details["component_count"] = max(
                        int(details["component_count"]),
                        int(chunk_details.get("component_count", 0)),
                    )
                    for field in (
                        "advisory_count",
                        "candidate_count",
                        "affected_count",
                        "changed_count",
                    ):
                        details[field] = int(details[field]) + int(chunk_details.get(field, 0))
            else:
                details = {
                    "trigger_type": f"advisory-catalog-{activation['action']}",
                    "component_count": 0,
                    "advisory_count": 0,
                    "candidate_count": 0,
                    "affected_count": 0,
                    "changed_count": 0,
                }
            if self.evaluator is evaluate_vulnerabilities and type(self.advisory_store) is SqlAdvisoryStore:
                # Partial change lists cannot prove a full source search.
                coverage = self.evaluator(
                    trigger_type="source-coverage", requested_by=actor,
                    coverage_activation=activation_id, update_findings=False,
                )
                details["coverage_run_id"] = coverage.run_id
            self.store.mark_reevaluation(
                activation_id,
                status="completed",
                run_ids=run_ids,
                impact=details,
            )
            return {"status": "completed", "run_ids": run_ids, "details": details}
        except Exception as exc:  # Catalog stays active; record a retryable degraded state.
            code, _ = _known_error(exc)
            # Pairs the completed chunks applied are not decided again by a
            # retry: the finding evaluation they owe is recorded as failed,
            # for recovery.
            if run_ids:
                try:
                    self.finding_obligations(list(run_ids), status="failed", error_code=code)
                except Exception as record_exc:  # noqa: BLE001
                    LOGGER.error("finding obligations could not be recorded safely: %s", type(record_exc).__name__)
            try:
                self.store.mark_reevaluation(
                    activation_id,
                    status="failed",
                    run_ids=run_ids,
                    error_code=code,
                    impact=failure_impact,
                )
            except Exception as record_exc:  # noqa: BLE001
                LOGGER.error("catalog reevaluation failure could not be recorded safely: %s", type(record_exc).__name__)
            return {"status": "failed", "run_ids": run_ids, "error_code": code}
