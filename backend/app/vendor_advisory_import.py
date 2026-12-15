"""Reviewed offline import of one vendor's advisories for one product family.

A vendor publishes advisories in its own terms: its product identifiers,
release channels, publisher and display names, architectures, platforms and
record revisions. This module converts an offline vendor document into the
existing ``oaw.advisory-catalog.v1`` contract without widening or guessing:

* A vendor product is imported only through a reviewed import profile that
  binds its exact product identifier and release channel to one reviewed
  product mapping revision (``product_identity``). The vendor's publisher,
  display name, platforms and architectures must resolve, combination by
  combination, to exactly that mapping. Anything else is rejected, or, when
  the profile does not bind the product at all, reported as unknown coverage
  and never emitted, so it can never become "not affected".
* Vendor source revision, record revision, withdrawal, retrieval time,
  publisher, channel and architecture are kept in an import report bound to
  the catalog checksum. Record revisions may only move forward against a
  previous import; equal revisions with different content, silent removal
  and aliases moving between advisories are rejected.
* The catalog is published only as a signed bundle. ``build_bundle_manifest``
  produces the unsigned manifest for offline signing and
  ``preview_signed_vendor_import`` verifies it through ``advisory_bundle``
  and returns the existing preview. Nothing here activates a catalog.
* Synthetic input is labelled in the signed catalog itself and is never
  eligible for activation or coverage claims.

The vendor document carries only vendor statements. Scores and applicability
from supplemental public vulnerability databases are not accepted here; they
remain separate sources with their own attribution.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from itertools import product as combinations
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from .advisory_bundle import parse_manifest_bytes, preview_bundle, verify_bundle
from .advisory_catalog import AdvisoryCatalog, CatalogValidationError, parse_catalog_bytes
from .advisory_feed_registry import FeedSource, ReviewedFeedRegistry, is_laboratory_source
from .advisory_mirror import canonical_json_bytes
from .component_intelligence import normalized_token
from .product_identity import ProductMapping, ProductMappingCatalog, resolve_product_identity
from .vulnerability_matching import reviewed_mapping_namespace


DOCUMENT_SCHEMA_VERSION = "oaw.vendor-advisory-import.v1"
PROFILE_SCHEMA_VERSION = "oaw.vendor-import-profile.v1"
REPORT_SCHEMA_VERSION = "oaw.vendor-advisory-import-report.v1"
MAX_DOCUMENT_BYTES = 8 << 20
MAX_PROFILE_BYTES = 256 << 10
MAX_VENDOR_ADVISORIES = 20_000
MAX_SOURCE_FUTURE_SKEW = timedelta(minutes=5)
MAX_SOURCE_HISTORY = 64
SYNTHETIC_CATALOG_PREFIX = "synthetic-lab:"
SYNTHETIC_PROVENANCE_NOTE = "Synthetic laboratory input; not workstation coverage."

# Dotted numeric versions only: the generic comparator would otherwise order
# letters and qualifiers that this vendor scheme has not been reviewed for.
_VERSION_RE = re.compile(r"^[0-9]{1,9}(?:\.[0-9]{1,9}){1,5}$")
_CVE_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,19}$")
_ALIAS_RE = re.compile(r"^[A-Z][A-Z0-9]{1,15}-[A-Z0-9][A-Z0-9.:-]{1,100}$")
_MAPPING_REF_RE = re.compile(r"^(pmap-[a-z0-9][a-z0-9-]{1,62})@r([1-9][0-9]{0,6})$")

VENDOR_SEVERITY = {"critical": "critical", "important": "high", "moderate": "medium", "low": "low"}


class VendorImportError(ValueError):
    """A bounded, API-safe vendor import rejection."""

    def __init__(self, code: str, summary: str) -> None:
        super().__init__(summary)
        self.code = code[:80]
        self.summary = summary[:240]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _require_timezone(value: datetime | None) -> datetime | None:
    if value is not None and (value.tzinfo is None or value.utcoffset() is None):
        raise ValueError("timestamps must include a timezone")
    return value.astimezone(timezone.utc) if value is not None else None


def _scope_tokens(values: tuple[str, ...]) -> tuple[str, ...]:
    tokens = tuple(normalized_token(value, limit=80) for value in values)
    if any(not token for token in tokens):
        raise ValueError("scope values must contain an identifying token")
    if len(tokens) != len(set(tokens)):
        raise ValueError("scope values contain duplicates")
    return tuple(sorted(tokens))


class VendorRange(_Strict):
    introduced: str | None = None
    introduced_unbounded: bool = False
    fixed: str | None = None
    last_affected: str | None = None

    @field_validator("introduced", "fixed", "last_affected")
    @classmethod
    def _version(cls, value: str | None) -> str | None:
        if value is not None and not _VERSION_RE.fullmatch(value):
            raise ValueError("vendor versions must be dotted numeric")
        return value

    @model_validator(mode="after")
    def _boundaries(self) -> "VendorRange":
        if (self.introduced is not None) == self.introduced_unbounded:
            raise ValueError("a range needs exactly one lower boundary")
        if (self.fixed is not None) == (self.last_affected is not None):
            raise ValueError("a range needs exactly one upper boundary")
        return self


class VendorProduct(_Strict):
    product_id: str = Field(..., pattern=r"^[a-z0-9][a-z0-9._-]{1,79}$")
    publisher: str = Field(..., min_length=1, max_length=160)
    name: str = Field(..., min_length=1, max_length=160)
    release_channel: str = Field(..., pattern=r"^[a-z][a-z0-9-]{1,31}$")
    platforms: tuple[str, ...] = Field(..., min_length=1, max_length=8)
    architectures: tuple[str, ...] = Field(..., min_length=1, max_length=8)
    ranges: tuple[VendorRange, ...] = Field(..., min_length=1, max_length=32)

    @field_validator("publisher", "name")
    @classmethod
    def _identifying(cls, value: str) -> str:
        if not normalized_token(value, limit=160):
            raise ValueError("value must contain an identifying token")
        return value

    @field_validator("platforms", "architectures")
    @classmethod
    def _scope(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        return _scope_tokens(values)


class VendorAdvisory(_Strict):
    id: str = Field(..., pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{2,119}$")
    revision: int = Field(..., ge=1, le=1_000_000)
    aliases: tuple[str, ...] = Field(default=(), max_length=32)
    title: str = Field(..., min_length=1, max_length=240)
    summary: str = Field(..., min_length=1, max_length=1_000)
    severity: Literal["critical", "important", "moderate", "low"]
    published_at: datetime
    modified_at: datetime
    withdrawn_at: datetime | None = None
    products: tuple[VendorProduct, ...] = Field(..., min_length=1, max_length=64)

    @field_validator("published_at", "modified_at", "withdrawn_at")
    @classmethod
    def _timezone(cls, value: datetime | None) -> datetime | None:
        return _require_timezone(value)

    @model_validator(mode="after")
    def _timeline(self) -> "VendorAdvisory":
        if self.modified_at < self.published_at:
            raise ValueError("modified_at must not precede published_at")
        if self.withdrawn_at is not None and self.withdrawn_at < self.published_at:
            raise ValueError("withdrawn_at must not precede published_at")
        return self


class VendorSource(_Strict):
    name: str = Field(..., min_length=1, max_length=120)
    revision: str = Field(..., min_length=1, max_length=80)
    license: str = Field(..., min_length=1, max_length=120)
    provenance: str = Field(..., min_length=1, max_length=300)
    published_at: datetime
    retrieved_at: datetime

    @field_validator("published_at", "retrieved_at")
    @classmethod
    def _timezone(cls, value: datetime) -> datetime | None:
        return _require_timezone(value)


class VendorDocument(_Strict):
    schema_version: Literal["oaw.vendor-advisory-import.v1"]
    source: VendorSource
    advisories: tuple[VendorAdvisory, ...] = Field(..., min_length=1, max_length=MAX_VENDOR_ADVISORIES)


class ProductBinding(_Strict):
    product_id: str = Field(..., pattern=r"^[a-z0-9][a-z0-9._-]{1,79}$")
    release_channel: str = Field(..., pattern=r"^[a-z][a-z0-9-]{1,31}$")
    mapping_ref: str = Field(..., pattern=_MAPPING_REF_RE.pattern)


class VendorImportProfile(_Strict):
    """The reviewed scope of one vendor import: source, licence and bound products."""

    schema_version: Literal["oaw.vendor-import-profile.v1"]
    profile_id: str = Field(..., pattern=r"^[a-z0-9][a-z0-9-]{2,63}$")
    input_class: Literal["synthetic", "licensed-vendor"]
    source_name: str = Field(..., min_length=1, max_length=120)
    publisher: str = Field(..., min_length=1, max_length=160)
    accepted_licenses: tuple[str, ...] = Field(..., min_length=1, max_length=16)
    license_review: Literal["approved", "review-required"]
    maximum_source_age_hours: int = Field(..., ge=1, le=8760)
    bindings: tuple[ProductBinding, ...] = Field(..., min_length=1, max_length=256)

    @model_validator(mode="after")
    def _unambiguous(self) -> "VendorImportProfile":
        products = [item.product_id for item in self.bindings]
        refs = [item.mapping_ref for item in self.bindings]
        if len(products) != len(set(products)):
            raise ValueError("each vendor product may be bound once")
        if len(refs) != len(set(refs)):
            raise ValueError("each reviewed mapping may be bound to one vendor product")
        if len(self.accepted_licenses) != len(set(self.accepted_licenses)):
            raise ValueError("accepted licenses contain duplicates")
        return self


@dataclass(frozen=True)
class VendorImportResult:
    catalog: AdvisoryCatalog
    catalog_bytes: bytes
    catalog_checksum: str
    report: dict[str, Any]


def _iso(value: datetime | None) -> str | None:
    return None if value is None else value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _reject_duplicate_pairs(code: str):
    def hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise VendorImportError(code, "JSON object contains a duplicate key")
            result[key] = value
        return result

    return hook


def _load_json(data: bytes, *, maximum: int, prefix: str) -> dict[str, Any]:
    if len(data) > maximum:
        raise VendorImportError(f"{prefix}-too-large", f"{prefix} exceeds its size limit")
    if data.startswith(b"\xef\xbb\xbf"):
        raise VendorImportError(f"{prefix}-invalid-json", f"{prefix} must be UTF-8 JSON without a byte-order mark")
    try:
        raw = json.loads(data.decode("utf-8"), object_pairs_hook=_reject_duplicate_pairs(f"{prefix}-duplicate-key"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VendorImportError(f"{prefix}-invalid-json", f"{prefix} must be UTF-8 JSON") from exc
    if not isinstance(raw, dict):
        raise VendorImportError(f"{prefix}-invalid-json", f"{prefix} root must be an object")
    return raw


def parse_import_profile(data: bytes) -> VendorImportProfile:
    try:
        raw = _load_json(data, maximum=MAX_PROFILE_BYTES, prefix="profile")
        return VendorImportProfile.model_validate(raw)
    except VendorImportError as exc:
        raise VendorImportError("profile-invalid", exc.summary) from exc
    except ValidationError as exc:
        raise VendorImportError("profile-invalid", f"import profile validation failed: {exc.error_count()} error(s)") from exc


def _parse_document(data: bytes) -> VendorDocument:
    raw = _load_json(data, maximum=MAX_DOCUMENT_BYTES, prefix="document")
    try:
        return VendorDocument.model_validate(raw)
    except ValidationError as exc:
        raise VendorImportError("document-invalid", f"vendor document validation failed: {exc.error_count()} error(s)") from exc


def _normalized_aliases(record: VendorAdvisory) -> list[str]:
    aliases: list[str] = []
    for value in record.aliases:
        alias = value.strip().upper()
        if not _ALIAS_RE.fullmatch(alias) or (alias.startswith("CVE-") and not _CVE_RE.fullmatch(alias)):
            raise VendorImportError("alias-malformed", "advisory alias is not a well-formed identifier")
        if alias in aliases:
            raise VendorImportError("alias-duplicate", "advisory lists the same alias more than once")
        if alias == record.id.upper():
            raise VendorImportError("alias-conflict", "advisory alias names the advisory itself")
        aliases.append(alias)
    return sorted(aliases)


def _bound_mapping(binding: ProductBinding, mappings: ProductMappingCatalog) -> ProductMapping:
    match = _MAPPING_REF_RE.fullmatch(binding.mapping_ref)
    assert match is not None  # enforced by the profile schema
    mapping_id, revision = match.group(1), int(match.group(2))
    mapping = next((item for item in mappings.mappings if item.mapping_id == mapping_id), None)
    if mapping is None or mapping.revision < revision:
        raise VendorImportError("mapping-missing", "bound product mapping revision is not in the reviewed catalog")
    if mapping.revision > revision:
        raise VendorImportError("mapping-revision-not-current", "bound product mapping has a newer reviewed revision")
    if mapping.status != "reviewed":
        raise VendorImportError("mapping-withdrawn", "bound product mapping has been withdrawn")
    return mapping


def _verify_identity(
    item: VendorProduct,
    binding: ProductBinding,
    mapping: ProductMapping,
    mappings: ProductMappingCatalog,
) -> None:
    """The vendor scope must be exactly the bound mapping's reviewed scope.

    Every platform and architecture the vendor names must resolve to the bound
    mapping (no widening), and the vendor must name every platform and
    architecture that mapping covers: the emitted entry constrains matching,
    so a narrower vendor scope would turn reviewed installs outside it into
    "not affected". An unbounded mapping scope cannot be equated and is rejected.
    """

    for platform, architecture in combinations(item.platforms, item.architectures):
        identity = resolve_product_identity(
            mappings,
            {
                "ecosystem": mapping.observed.ecosystem,
                "vendor": item.publisher,
                "normalized_name": item.name,
                "asset_platform": platform,
                "architecture": architecture,
            },
        )
        if identity["state"] == "conflicted":
            raise VendorImportError("identity-conflicted", "vendor product resolves to more than one reviewed product")
        if identity["state"] != "reviewed" or identity.get("mapping_ref") != binding.mapping_ref:
            raise VendorImportError("identity-not-reviewed", "vendor product scope is outside its reviewed identity")
    for reviewed, stated in (
        (mapping.observed.platforms, item.platforms),
        (mapping.observed.architectures, item.architectures),
    ):
        scope = {normalized_token(value, limit=80) for value in reviewed}
        if not scope or scope != set(stated):
            raise VendorImportError(
                "identity-scope-mismatch",
                "vendor product scope differs from the bound mapping's reviewed scope",
            )


def _reject_unbound_alias_of_bound_identity(
    item: VendorProduct,
    mappings: ProductMappingCatalog,
    bound_refs: set[str],
    ecosystems: set[str],
) -> None:
    """An unbound vendor product must not be another name for a bound reviewed identity."""

    for ecosystem, platform, architecture in combinations(sorted(ecosystems), item.platforms, item.architectures):
        identity = resolve_product_identity(
            mappings,
            {
                "ecosystem": ecosystem,
                "vendor": item.publisher,
                "normalized_name": item.name,
                "asset_platform": platform,
                "architecture": architecture,
            },
        )
        refs = {identity.get("mapping_ref"), *identity.get("candidate_refs", [])}
        if refs & bound_refs:
            raise VendorImportError(
                "identity-ambiguous",
                "an unbound vendor product resolves to a bound reviewed identity",
            )


def _reject_ambiguous_bindings(profile: VendorImportProfile, mappings: ProductMappingCatalog) -> None:
    """Two bindings must never emit entries for one canonical product.

    Inventory carries no release channel, so two channels (or two mappings)
    sharing a canonical product could not be told apart once activated. The
    mapping catalog holds one revision per mapping, and the binding's exact
    revision is checked separately; two bindings of one mapping also collide.
    """

    seen: set[tuple[str, str, str]] = set()
    for binding in profile.bindings:
        match = _MAPPING_REF_RE.fullmatch(binding.mapping_ref)
        assert match is not None  # enforced by the profile schema
        for mapping in (item for item in mappings.mappings if item.mapping_id == match.group(1)):
            key = (
                mapping.observed.ecosystem,
                normalized_token(mapping.canonical.vendor, limit=160),
                normalized_token(mapping.canonical.product),
            )
            if key in seen:
                raise VendorImportError(
                    "binding-ambiguous",
                    "two reviewed bindings emit entries for the same canonical product",
                )
            seen.add(key)


def _affected_entry(item: VendorProduct, mapping: ProductMapping) -> dict[str, Any]:
    ranges = []
    for version_range in item.ranges:
        value: dict[str, Any] = {}
        if version_range.introduced_unbounded:
            value["introduced_unbounded"] = True
        else:
            value["introduced"] = version_range.introduced
        if version_range.fixed is not None:
            value["fixed"] = version_range.fixed
        else:
            value["last_affected"] = version_range.last_affected
        ranges.append(value)
    # Vendor range order, not lexical order: "900.0.0.10" must not precede "900.0.0.9".
    fixed = list(dict.fromkeys(boundary.fixed for boundary in item.ranges if boundary.fixed is not None))
    return {
        "ecosystem": mapping.observed.ecosystem,
        "name": mapping.canonical.product,
        "vendor": mapping.canonical.vendor,
        # The exact reviewed mapping revision, so assessment binds to it alone.
        "namespace": reviewed_mapping_namespace(mapping.ref),
        "ranges": ranges,
        "fixed_versions": fixed,
        "architectures": list(item.architectures),
        "platforms": list(item.platforms),
    }


def _record_digest(record: VendorAdvisory) -> str:
    return hashlib.sha256(canonical_json_bytes(record)).hexdigest()


def _check_freshness(source: VendorSource, profile: VendorImportProfile, now: datetime) -> dict[str, Any]:
    if source.retrieved_at > now + MAX_SOURCE_FUTURE_SKEW:
        raise VendorImportError("source-future-dated", "vendor retrieval time is in the future")
    if source.published_at > source.retrieved_at + MAX_SOURCE_FUTURE_SKEW:
        raise VendorImportError("source-timeline-invalid", "vendor publication follows its retrieval")
    age = max(now - source.retrieved_at, timedelta(0))
    if age > timedelta(hours=profile.maximum_source_age_hours):
        raise VendorImportError("source-stale", "vendor document is older than the reviewed maximum age")
    return {
        "retrieved_at": _iso(source.retrieved_at),
        "evaluated_at": _iso(now),
        "age_seconds": int(age.total_seconds()),
        "maximum_age_hours": profile.maximum_source_age_hours,
        "state": "current",
    }


def _coverage_claim(profile: VendorImportProfile) -> str:
    if profile.input_class == "synthetic":
        return "synthetic-laboratory-not-coverage"
    return "reviewed-vendor-source" if profile.license_review == "approved" else "license-review-required"


def _verify_previous_integrity(previous: VendorImportResult) -> None:
    """The previous report must describe exactly the previous catalog bytes."""

    report = previous.report
    if not (
        hashlib.sha256(previous.catalog_bytes).hexdigest()
        == previous.catalog_checksum
        == report.get("catalog_checksum")
        and report.get("catalog_version") == previous.catalog.catalog_version
        and canonical_json_bytes(previous.catalog) == previous.catalog_bytes
    ):
        raise VendorImportError("previous-import-invalid", "previous import report and catalog do not agree")
    described = {
        item["advisory_id"].casefold(): (list(item["aliases"]), item["withdrawn_at"])
        for item in report.get("records", [])
    }
    signed = {
        record.id.casefold(): (list(record.aliases), _iso(record.withdrawn_at))
        for record in previous.catalog.advisories
    }
    if described != signed:
        raise VendorImportError("previous-import-invalid", "previous import report and catalog do not agree")


def _source_history(previous: VendorImportResult | None) -> list[dict[str, str]]:
    if previous is None:
        return []
    entry = {"revision": previous.report["source"]["revision"], "catalog_checksum": previous.catalog_checksum}
    return [*previous.report.get("source_history", []), entry][-MAX_SOURCE_HISTORY:]


def _check_previous(
    previous: VendorImportResult,
    profile: VendorImportProfile,
    source: VendorSource,
    records: list[dict[str, Any]],
    modified: dict[str, datetime],
) -> None:
    before = previous.report
    _verify_previous_integrity(previous)
    if before.get("profile_id") != profile.profile_id or before.get("source", {}).get("name") != source.name:
        raise VendorImportError("previous-import-mismatch", "previous import belongs to another profile or source")
    earlier = {item["advisory_id"].casefold(): item for item in before.get("records", [])}
    current = {item["advisory_id"].casefold(): item for item in records}
    earlier_aliases = {alias: key for key, item in earlier.items() for alias in item["aliases"]}
    for key, item in current.items():
        for alias in item["aliases"]:
            owner = earlier_aliases.get(alias)
            if owner is not None and owner != key:
                raise VendorImportError("alias-conflict", "alias moved to a different advisory")
    for key, item in current.items():
        prior = earlier.get(key)
        if prior is None:
            continue
        if prior["withdrawn_at"] is not None and item["withdrawn_at"] is None:
            raise VendorImportError("withdrawal-reversed", "a withdrawn advisory cannot be silently reinstated")
        if item["vendor_revision"] < prior["vendor_revision"]:
            raise VendorImportError("revision-regression", "vendor record revision moved backwards")
        if item["vendor_revision"] == prior["vendor_revision"]:
            if item["content_digest"] != prior["content_digest"]:
                raise VendorImportError("revision-equivocation", "same vendor revision carries different content")
        elif modified[key] < datetime.fromisoformat(prior["modified_at"].replace("Z", "+00:00")):
            raise VendorImportError("revision-timeline-invalid", "newer vendor revision predates the previous one")
    if set(earlier) - set(current):
        raise VendorImportError(
            "advisory-removed-without-withdrawal",
            "a previously imported advisory is missing; vendors must withdraw it explicitly",
        )


def import_vendor_advisories(
    data: bytes,
    *,
    profile: VendorImportProfile,
    mappings: ProductMappingCatalog,
    now: datetime,
    previous: VendorImportResult | None = None,
) -> VendorImportResult:
    """Convert one offline vendor document into a reviewed advisory catalog.

    Pure and offline: reads only its arguments, writes nothing and activates
    nothing. Any ambiguity or widening rejects the whole import.
    """

    current = now.astimezone(timezone.utc)
    document = _parse_document(data)
    source = document.source
    if source.name != profile.source_name:
        raise VendorImportError("source-mismatch", "vendor source does not match the import profile")
    if source.license not in profile.accepted_licenses:
        raise VendorImportError("license-not-accepted", "vendor license is not accepted by the import profile")
    freshness = _check_freshness(source, profile, current)
    _reject_ambiguous_bindings(profile, mappings)

    bindings = {item.product_id: item for item in profile.bindings}
    publisher = normalized_token(profile.publisher, limit=160)
    ordered = sorted(document.advisories, key=lambda item: (item.id.casefold(), item.id))
    identifiers: dict[str, str] = {}
    for record in ordered:
        if identifiers.setdefault(record.id.upper(), record.id) != record.id:
            raise VendorImportError("advisory-duplicate", "vendor advisory identifiers are not unique")

    alias_owner: dict[str, str] = {}
    advisories: list[dict[str, Any]] = []
    records: list[dict[str, Any]] = []
    modified: dict[str, datetime] = {}
    unreviewed_products: list[dict[str, Any]] = []
    unreviewed_advisories: list[str] = []
    bound_refs = {item.mapping_ref for item in profile.bindings}
    ecosystems = {item.observed.ecosystem for item in mappings.mappings if item.ref in bound_refs}
    latest = source.retrieved_at + MAX_SOURCE_FUTURE_SKEW
    for record in ordered:
        if any(value is not None and value > latest for value in (record.published_at, record.modified_at, record.withdrawn_at)):
            raise VendorImportError("record-future-dated", "vendor record time follows the document's retrieval")
        aliases = _normalized_aliases(record)
        for alias in aliases:
            if alias in identifiers or alias_owner.setdefault(alias, record.id) != record.id:
                raise VendorImportError("alias-conflict", "alias is claimed by more than one advisory")
        product_ids = [item.product_id for item in record.products]
        if len(product_ids) != len(set(product_ids)):
            raise VendorImportError("product-duplicate", "advisory lists the same vendor product twice")
        affected: list[dict[str, Any]] = []
        bound: list[dict[str, Any]] = []
        for item in record.products:
            binding = bindings.get(item.product_id)
            if binding is None:
                _reject_unbound_alias_of_bound_identity(item, mappings, bound_refs, ecosystems)
                unreviewed_products.append(
                    {
                        "advisory_id": record.id,
                        "product_id": item.product_id,
                        "publisher": item.publisher,
                        "name": item.name,
                        "release_channel": item.release_channel,
                        "coverage": "unknown",
                    }
                )
                continue
            if item.release_channel != binding.release_channel:
                raise VendorImportError("channel-mismatch", "vendor release channel differs from the reviewed binding")
            if normalized_token(item.publisher, limit=160) != publisher:
                raise VendorImportError("publisher-mismatch", "vendor product publisher differs from the import profile")
            mapping = _bound_mapping(binding, mappings)
            _verify_identity(item, binding, mapping, mappings)
            affected.append(_affected_entry(item, mapping))
            bound.append(
                {
                    "product_id": item.product_id,
                    "publisher": item.publisher,
                    "name": item.name,
                    "release_channel": item.release_channel,
                    "architectures": list(item.architectures),
                    "platforms": list(item.platforms),
                    "mapping_ref": binding.mapping_ref,
                    "canonical": {"vendor": mapping.canonical.vendor, "product": mapping.canonical.product},
                }
            )
        if not affected:
            unreviewed_advisories.append(record.id)
            continue
        advisories.append(
            {
                "id": record.id,
                "aliases": aliases,
                "title": record.title,
                "summary": record.summary,
                "severity": VENDOR_SEVERITY[record.severity],
                "severity_basis": "upstream-categorical",
                "upstream_severity": record.severity,
                "published_at": _iso(record.published_at),
                "modified_at": _iso(record.modified_at),
                "withdrawn_at": _iso(record.withdrawn_at),
                "affected": affected,
            }
        )
        records.append(
            {
                "advisory_id": record.id,
                "vendor_revision": record.revision,
                "content_digest": _record_digest(record),
                "modified_at": _iso(record.modified_at),
                "withdrawn_at": _iso(record.withdrawn_at),
                "aliases": aliases,
                "products": bound,
            }
        )
        modified[record.id.casefold()] = record.modified_at
    if not advisories:
        raise VendorImportError("no-reviewed-products", "vendor document names no product bound by the import profile")
    if previous is not None:
        _check_previous(previous, profile, source, records, modified)

    synthetic = profile.input_class == "synthetic"
    provenance = f"{source.provenance} Import profile {profile.profile_id}; retrieved {_iso(source.retrieved_at)}."
    if synthetic:
        provenance = f"{provenance} {SYNTHETIC_PROVENANCE_NOTE}"
    catalog_version = f"{profile.profile_id}:{source.revision}"
    if synthetic:
        catalog_version = SYNTHETIC_CATALOG_PREFIX + catalog_version
    if len(catalog_version) > 120:
        raise VendorImportError("document-invalid", "profile and source revision exceed the catalog version limit")
    document_value = {
        "schema_version": "oaw.advisory-catalog.v1",
        "catalog_version": catalog_version,
        "source": {
            "name": source.name,
            "version": source.revision,
            "license": source.license,
            "provenance": provenance,
        },
        "generated_at": _iso(source.published_at),
        "advisories": advisories,
    }
    try:
        catalog, checksum = parse_catalog_bytes(canonical_json_bytes(document_value))
    except CatalogValidationError as exc:
        raise VendorImportError("catalog-invalid", "vendor advisories do not form a valid reviewed catalog") from exc
    catalog_bytes = canonical_json_bytes(catalog)
    if hashlib.sha256(catalog_bytes).hexdigest() != checksum:
        raise VendorImportError("catalog-canonicalization-failed", "catalog canonical digest could not be verified")
    history = _source_history(previous)
    if any(item["revision"] == source.revision and item["catalog_checksum"] != checksum for item in history):
        raise VendorImportError("source-revision-equivocation", "same vendor source revision carries different content")

    report = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "profile_id": profile.profile_id,
        "input_class": profile.input_class,
        "coverage_claim": _coverage_claim(profile),
        "license_review": profile.license_review,
        "source": {
            "name": source.name,
            "revision": source.revision,
            "license": source.license,
            "provenance": source.provenance,
            "published_at": _iso(source.published_at),
            "document_sha256": hashlib.sha256(data).hexdigest(),
        },
        "freshness": freshness,
        "source_history": history,
        "catalog_version": catalog.catalog_version,
        "catalog_checksum": checksum,
        "mapping_catalog": {"catalog_version": mappings.catalog_version, "checksum": mappings.checksum},
        "records": records,
        "unreviewed_products": sorted(unreviewed_products, key=lambda item: (item["advisory_id"], item["product_id"])),
        "unreviewed_advisories": unreviewed_advisories,
    }
    return VendorImportResult(catalog=catalog, catalog_bytes=catalog_bytes, catalog_checksum=checksum, report=report)


def vendor_profile_digest(profile: VendorImportProfile) -> str:
    """Digest of the reviewed profile as the registry pins it."""

    return hashlib.sha256(canonical_json_bytes(profile.model_dump(mode="json"))).hexdigest()


def parse_bound_profile(source: FeedSource) -> VendorImportProfile:
    """The reviewed profile a registry source pins, verified against its digest."""

    binding = source.vendor_import
    if binding is None:
        raise VendorImportError("vendor-profile-unbound", "source does not pin a reviewed vendor import profile")
    try:
        profile = VendorImportProfile.model_validate(binding.profile)
    except ValidationError as exc:
        raise VendorImportError("vendor-profile-invalid", "pinned vendor import profile is invalid") from exc
    if vendor_profile_digest(profile) != binding.profile_sha256:
        raise VendorImportError("vendor-profile-digest-mismatch", "pinned vendor import profile does not match its digest")
    return profile


def _range_is_vendor_shaped(item: Any) -> bool:
    versions = [value for value in (item.introduced, item.fixed, item.last_affected) if value is not None]
    return (
        all(_VERSION_RE.fullmatch(value) for value in versions)
        and (item.introduced is not None) != item.introduced_unbounded
        and (item.fixed is not None) != (item.last_affected is not None)
        and item.introduced_inclusive
        and not item.fixed_inclusive
        and item.last_affected_inclusive
    )


def verify_vendor_catalog(
    catalog: AdvisoryCatalog,
    *,
    profile: VendorImportProfile,
    mappings: ProductMappingCatalog,
) -> list[dict[str, Any]]:
    """Re-derive, from the signed catalog alone, the records a reviewed import emits.

    The trusted inputs are the signed catalog, the pinned profile and the
    configured mapping catalog. Every entry must be exactly one bound, current
    reviewed mapping with its full reviewed scope; nothing the import never
    emits may appear. Returns the per-record provenance used for history.
    """

    synthetic = profile.input_class == "synthetic"
    expected_version = f"{profile.profile_id}:{catalog.source.version}"
    if synthetic:
        expected_version = SYNTHETIC_CATALOG_PREFIX + expected_version
    provenance = catalog.source.provenance
    if catalog.catalog_version != expected_version:
        raise VendorImportError("vendor-catalog-version-mismatch", "catalog version is not this profile's import")
    if catalog.source.name != profile.source_name:
        raise VendorImportError("source-mismatch", "catalog source does not match the import profile")
    if catalog.source.license not in profile.accepted_licenses:
        raise VendorImportError("license-not-accepted", "catalog license is not accepted by the import profile")
    if f"Import profile {profile.profile_id};" not in provenance:
        raise VendorImportError("vendor-provenance-mismatch", "catalog provenance does not name the import profile")
    if (SYNTHETIC_PROVENANCE_NOTE in provenance) != synthetic:
        raise VendorImportError("vendor-classification-contradictory", "catalog synthetic label disagrees with the profile")
    _reject_ambiguous_bindings(profile, mappings)
    allowed: dict[tuple[Any, ...], str] = {}
    for binding in profile.bindings:
        mapping = _bound_mapping(binding, mappings)
        key = (
            mapping.observed.ecosystem,
            mapping.canonical.product,
            mapping.canonical.vendor,
            tuple(sorted(normalized_token(value, limit=80) for value in mapping.observed.platforms)),
            tuple(sorted(normalized_token(value, limit=80) for value in mapping.observed.architectures)),
            reviewed_mapping_namespace(binding.mapping_ref),
        )
        allowed[key] = binding.mapping_ref
    records: list[dict[str, Any]] = []
    for record in catalog.advisories:
        if (
            record.severity_basis != "upstream-categorical"
            or VENDOR_SEVERITY.get(str(record.upstream_severity)) != record.severity
            or record.cvss is not None
            or record.known_exploited
            or record.references
            or record.upstream
            or record.related
            or record.source_record_url is not None
            or record.severity_vectors
            or record.credits
        ):
            raise VendorImportError("vendor-record-unrelated-content", "catalog record carries content the import never emits")
        refs: list[str] = []
        for entry in record.affected:
            key = (
                entry.ecosystem,
                entry.name,
                entry.vendor,
                tuple(sorted(normalized_token(value, limit=80) for value in entry.platforms)),
                tuple(sorted(normalized_token(value, limit=80) for value in entry.architectures)),
                entry.namespace,
            )
            ref = allowed.get(key)
            if ref is None or ref in refs:
                raise VendorImportError("vendor-entry-unbound", "catalog entry is not exactly one bound reviewed mapping")
            fixed = list(dict.fromkeys(item.fixed for item in entry.ranges if item.fixed is not None))
            if (
                entry.identifier is not None
                or entry.exact_versions
                or not entry.ranges
                or not all(_range_is_vendor_shaped(item) for item in entry.ranges)
                or entry.fixed_versions != fixed
            ):
                raise VendorImportError("vendor-entry-unbound", "catalog entry ranges are not the reviewed vendor form")
            refs.append(ref)
        records.append(
            {
                "advisory_id": record.id,
                "content_digest": hashlib.sha256(canonical_json_bytes(record)).hexdigest(),
                "modified_at": _iso(record.modified_at),
                "withdrawn_at": _iso(record.withdrawn_at),
                "aliases": list(record.aliases),
                "mapping_refs": sorted(refs),
            }
        )
    return records


def _instant(value: str) -> datetime:
    """A recorded revision time as an instant, so ordering never depends on how it was written."""

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError) as exc:
        raise VendorImportError("history-unverifiable", "recorded revision time is not a timestamp") from exc
    if parsed.tzinfo is None:
        raise VendorImportError("history-unverifiable", "recorded revision time has no offset")
    return parsed.astimezone(timezone.utc)


def check_source_revision(version: str, checksum: str, accepted: list[tuple[str, str]]) -> None:
    """One source revision names one catalog, across every catalog this source ever activated.

    ``accepted`` is the full server history, not the bounded report window, so
    equivocation is refused however many revisions came in between. The same
    revision with the same bytes is an idempotent replay.
    """

    for prior_version, prior_checksum in accepted:
        if prior_version == version and prior_checksum != checksum:
            raise VendorImportError(
                "source-revision-equivocation", "an accepted source revision is republished with different content"
            )


def check_vendor_identifiers(
    records: list[dict[str, Any]],
    accepted: list[list[dict[str, Any]]],
    *,
    foreign_ids: set[str],
) -> None:
    """Rollback can change the selected revision, never identifier ownership."""
    current = {item["advisory_id"].casefold(): item for item in records}
    if len(current) != len(records):
        raise VendorImportError("alias-conflict", "duplicate primary identifier")
    colliding = sorted(set(current) & {value.casefold() for value in foreign_ids})
    if colliding:
        raise VendorImportError("advisory-id-collision", "advisory identifier is already published by another source")
    # Primary IDs and aliases are one identifier namespace per source, compared
    # case-folded. Ownership comes from every accepted snapshot, not the latest
    # revisions: an identifier an advisory ever held (since dropped, withdrawn
    # or rolled back) stays its own and never moves to another advisory, as a
    # primary ID or as an alias. A conflict rejects the whole candidate.
    owner: dict[str, str] = {}
    for snapshot in accepted:
        for item in snapshot:
            key = item["advisory_id"].casefold()
            for identifier in (item["advisory_id"], *item["aliases"]):
                if owner.setdefault(identifier.casefold(), key) != key:
                    raise VendorImportError(
                        "history-alias-conflict", "accepted history gives one identifier to two advisories"
                    )
    claimed: dict[str, str] = {}
    for key, item in current.items():
        for identifier in (item["advisory_id"], *item["aliases"]):
            folded = identifier.casefold()
            if owner.get(folded, key) != key or claimed.setdefault(folded, key) != key:
                raise VendorImportError("alias-conflict", "an identifier moved to a different advisory")


def check_vendor_history(
    records: list[dict[str, Any]],
    accepted: list[list[dict[str, Any]]],
    *,
    foreign_ids: set[str] = frozenset(),  # type: ignore[assignment]
) -> dict[str, Any]:
    """Compare a candidate catalog with every catalog this source ever activated.

    ``accepted`` is authoritative history loaded by the server, never supplied
    by a caller. The high-water record of each advisory is its latest accepted
    revision, so rolling back to an older catalog never lowers it. Rejects
    regression, equivocation, reversed withdrawal, silent removal, any
    identifier (primary ID or alias) moving between advisories and identifiers
    already published by another source.
    """

    current = {item["advisory_id"].casefold(): item for item in records}
    high: dict[str, dict[str, Any]] = {}
    seen: dict[tuple[str, datetime], str] = {}
    for snapshot in accepted:
        for item in snapshot:
            key = item["advisory_id"].casefold()
            revision = (key, _instant(item["modified_at"]))
            if seen.setdefault(revision, item["content_digest"]) != item["content_digest"]:
                raise VendorImportError("history-equivocation", "accepted history holds two contents for one revision")
            prior = high.get(key)
            if prior is None or _instant(item["modified_at"]) > _instant(prior["modified_at"]) or (
                _instant(item["modified_at"]) == _instant(prior["modified_at"]) and item["withdrawn_at"] and not prior["withdrawn_at"]
            ):
                high[key] = item
    check_vendor_identifiers(records, accepted, foreign_ids=foreign_ids)
    for key, item in current.items():
        digest = seen.get((key, _instant(item["modified_at"])))
        if digest is not None and digest != item["content_digest"]:
            raise VendorImportError("revision-equivocation", "same vendor revision carries different content")
        prior = high.get(key)
        if prior is None:
            continue
        if _instant(item["modified_at"]) < _instant(prior["modified_at"]):
            raise VendorImportError("revision-regression", "vendor record revision moved backwards")
        if prior["withdrawn_at"] is not None and item["withdrawn_at"] is None:
            raise VendorImportError("withdrawal-reversed", "a withdrawn advisory cannot be silently reinstated")
    if set(high) - set(current):
        raise VendorImportError(
            "advisory-removed-without-withdrawal",
            "a previously activated advisory is missing; vendors must withdraw it explicitly",
        )
    return {
        "accepted_catalogs": len(accepted),
        "high_water_records": len(high),
        "new_records": len(set(current) - set(high)),
    }


def build_bundle_manifest(
    result: VendorImportResult,
    *,
    source: FeedSource,
    publisher_key_id: str,
    catalog_sequence: int,
    created_at: datetime,
    expires_at: datetime,
) -> bytes:
    """Canonical, unsigned manifest bytes for offline signing of ``result.catalog_bytes``.

    Holds no key and signs nothing.
    """

    catalog = result.catalog
    if catalog.source.license not in source.accepted_licenses:
        raise VendorImportError("license-not-accepted", "catalog license is not accepted by the reviewed feed source")
    if catalog.source.name != source.expected_catalog_source:
        raise VendorImportError("source-mismatch", "catalog source does not match the reviewed feed source")
    payload = result.catalog_bytes
    manifest = {
        "schema_id": "oaw.advisory-bundle.manifest.v1",
        "schema_version": 1,
        "source_id": source.source_id,
        "publisher_key_id": publisher_key_id,
        "catalog_version": catalog.catalog_version,
        "catalog_sequence": catalog_sequence,
        "created_at": _iso(created_at),
        "expires_at": _iso(expires_at),
        "payload_name": source.expected_payload_name,
        "payload_kind": "advisory-catalog",
        "payload_media_type": "application/vnd.openassetwatch.advisory-catalog+json",
        "payload_compression": "none",
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
        "compressed_bytes": len(payload),
        "uncompressed_bytes": len(payload),
        "advisory_count": len(catalog.advisories),
        "alias_count": sum(len(record.aliases) for record in catalog.advisories),
        "reference_count": sum(len(record.references) for record in catalog.advisories),
        "license_identifier": catalog.source.license,
        "attribution": source.required_attribution,
        "upstream_provenance": {
            "source_name": catalog.source.name,
            "source_version": catalog.source.version,
            "dataset_id": f"{result.report['profile_id']}:{catalog.source.version}"[:160],
            "retrieved_at": result.report["freshness"]["retrieved_at"],
        },
        "adapter_version": source.adapter_version,
        "minimum_supported_catalog_version": 1,
    }
    data = canonical_json_bytes(manifest)
    parse_manifest_bytes(data, maximum_bytes=source.limits.maximum_manifest_bytes)
    return data


def preview_signed_vendor_import(
    result: VendorImportResult,
    *,
    profile: VendorImportProfile,
    mappings: ProductMappingCatalog,
    manifest_bytes: bytes,
    signature_bytes: bytes,
    payload_bytes: bytes,
    source: FeedSource,
    registry: ReviewedFeedRegistry,
    previous_catalog: AdvisoryCatalog | None,
    now: datetime,
) -> dict[str, Any]:
    """Verify the signed bundle, bind it to this import and return its preview.

    Signature failures raise ``BundleVerificationError`` from the existing
    bundle contract. Classification, licence review and eligibility are
    derived from the signed catalog, the reviewed profile and the registry
    binding; the caller's report must agree with them and is never trusted for
    any of them. The preview never activates the catalog.
    """

    bundle = verify_bundle(
        manifest_bytes=manifest_bytes,
        signature_bytes=signature_bytes,
        payload_bytes=payload_bytes,
        source=source,
        registry=registry,
        now=now,
    )
    if bundle.catalog_checksum != result.catalog_checksum:
        raise VendorImportError("signed-catalog-mismatch", "signed catalog is not the catalog this import produced")
    trusted = verify_vendor_catalog(bundle.catalog, profile=profile, mappings=mappings)
    synthetic = profile.input_class == "synthetic"
    report = copy.deepcopy(result.report)
    described = [
        (item.get("advisory_id"), item.get("aliases"), item.get("withdrawn_at"))
        for item in report.get("records", [])
        if isinstance(item, dict)
    ]
    if (
        report.get("catalog_checksum") != bundle.catalog_checksum
        or report.get("catalog_version") != bundle.catalog.catalog_version
        or report.get("profile_id") != profile.profile_id
        or report.get("input_class") != profile.input_class
        or report.get("license_review") != profile.license_review
        or report.get("coverage_claim") != _coverage_claim(profile)
        or report.get("mapping_catalog") != {"catalog_version": mappings.catalog_version, "checksum": mappings.checksum}
        or described != [(item["advisory_id"], item["aliases"], item["withdrawn_at"]) for item in trusted]
    ):
        raise VendorImportError("report-mismatch", "import report does not describe the signed catalog")
    binding = source.vendor_import
    bound = (
        binding is not None
        and binding.profile_sha256 == vendor_profile_digest(profile)
        and binding.mapping_catalog_version == mappings.catalog_version
        and binding.mapping_catalog_sha256 == mappings.checksum
    )
    preview = preview_bundle(bundle, previous_catalog=previous_catalog, now=now).as_dict()
    preview.update(
        catalog_checksum=result.catalog_checksum,
        coverage_claim=_coverage_claim(profile),
        input_class=profile.input_class,
        license_review=profile.license_review,
        activation="not-activated",
        approval="explicit-admin-required",
        registry_binding="pinned" if bound else "unbound",
        activation_eligible=(
            bound
            and not synthetic
            and profile.input_class == "licensed-vendor"
            and profile.license_review == "approved"
            and not is_laboratory_source(source)
        ),
        vendor_import=report,
    )
    return preview
