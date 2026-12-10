"""Reviewed canonical product identity for observed software.

A publisher and display name reported by an operating system do not establish
which product an advisory names. A reviewed mapping records that judgement:
the exact observed publisher, name and platform scope it covers, the canonical
vendor/product it identifies, its source, reviewer basis and revision.

Mappings are local reviewed data. They are applied when vulnerability
matching runs and never rewrite the observation, its version or its evidence,
so a corrected or withdrawn mapping takes effect on re-evaluation without
changing history. Without a configured catalog nothing is mapped and matching
behaves exactly as before.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Literal, Mapping, Sequence

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from .component_intelligence import normalized_token
from .vendor_catalog import CatalogPathError, CatalogValidationError, _safe_open_read


SCHEMA_VERSION = "oaw.product-mappings.v1"
PRODUCT_MAPPINGS_PATH_ENV = "OPENASSETWATCH_PRODUCT_MAPPINGS_PATH"
MAX_MAPPING_BYTES = 1 << 20
MAX_MAPPINGS = 4096
REVIEWED_PRODUCT_PREFIX = "reviewed-product:"

IdentityState = Literal["reviewed", "unmapped", "withdrawn", "conflicted"]


class ProductMappingError(ValueError):
    """The mapping catalog or its path is unsafe, malformed or ambiguous."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ObservedScope(_Strict):
    ecosystem: str = Field(..., min_length=1, max_length=40)
    publisher: str = Field(..., min_length=1, max_length=160)
    name: str = Field(..., min_length=1, max_length=160)
    platforms: tuple[str, ...] = Field(default=(), max_length=8)
    architectures: tuple[str, ...] = Field(default=(), max_length=8)

    @field_validator("ecosystem", "publisher", "name")
    @classmethod
    def _normalizable(cls, value: str) -> str:
        if not normalized_token(value, limit=160):
            raise ValueError("value must contain an identifying token")
        return value


class CanonicalProduct(_Strict):
    vendor: str = Field(..., pattern=r"^[a-z0-9][a-z0-9._+~-]{0,79}$")
    product: str = Field(..., pattern=r"^[a-z0-9][a-z0-9._+~-]{0,79}$")


class ProductMapping(_Strict):
    mapping_id: str = Field(..., pattern=r"^pmap-[a-z0-9][a-z0-9-]{1,62}$")
    revision: int = Field(..., ge=1, le=1_000_000)
    status: Literal["reviewed", "withdrawn"]
    observed: ObservedScope
    canonical: CanonicalProduct
    source: str = Field(..., min_length=1, max_length=300)
    reviewer_basis: str = Field(..., min_length=1, max_length=300)
    reviewed_at: datetime

    @property
    def ref(self) -> str:
        return f"{self.mapping_id}@r{self.revision}"


class _CatalogDocument(_Strict):
    schema_version: Literal["oaw.product-mappings.v1"]
    catalog_version: str = Field(..., min_length=1, max_length=80)
    mappings: tuple[ProductMapping, ...] = Field(..., max_length=MAX_MAPPINGS)


@dataclass(frozen=True)
class ProductMappingCatalog:
    catalog_version: str
    checksum: str
    mappings: tuple[ProductMapping, ...]


def parse_product_mappings(data: bytes) -> ProductMappingCatalog:
    if len(data) > MAX_MAPPING_BYTES:
        raise ProductMappingError("product mapping catalog exceeds the maximum size")
    try:
        document = _CatalogDocument.model_validate(json.loads(data.decode("utf-8")))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProductMappingError("product mapping catalog must be UTF-8 JSON") from exc
    except ValidationError as exc:
        raise ProductMappingError(f"product mapping catalog validation failed: {exc.error_count()} error(s)") from exc
    identifiers = [item.mapping_id for item in document.mappings]
    if len(identifiers) != len(set(identifiers)):
        raise ProductMappingError("product mapping identifiers must be unique")
    canonical = json.dumps(document.model_dump(mode="json"), sort_keys=True, separators=(",", ":")).encode()
    return ProductMappingCatalog(
        catalog_version=document.catalog_version,
        checksum=hashlib.sha256(canonical).hexdigest(),
        mappings=document.mappings,
    )


def load_product_mappings(path: str | os.PathLike[str]) -> ProductMappingCatalog:
    """Read a local regular file without following a final-component symlink."""

    candidate = Path(path)
    if not candidate.is_absolute():
        raise ProductMappingError("product mapping path must be absolute")
    try:
        descriptor, handle = _safe_open_read(candidate)
    except (CatalogPathError, CatalogValidationError) as exc:
        raise ProductMappingError("product mapping catalog could not be opened safely") from exc
    try:
        data = handle.read(MAX_MAPPING_BYTES + 1)
    finally:
        handle.close()
        os.close(descriptor)
    return parse_product_mappings(data)


def load_configured_product_mappings(
    environ: Mapping[str, str] | None = None,
) -> ProductMappingCatalog | None:
    """The configured reviewed catalog, or None when none is configured."""

    configured = (os.environ if environ is None else environ).get(PRODUCT_MAPPINGS_PATH_ENV, "").strip()
    return load_product_mappings(configured) if configured else None


def _scope_applies(actual: Any, allowed: Sequence[str]) -> bool:
    if not allowed:
        return True
    value = normalized_token(actual, limit=80)
    return bool(value) and value in {normalized_token(item, limit=80) for item in allowed}


def _covers(item: ProductMapping, component: Mapping[str, Any]) -> bool:
    observed = item.observed
    return (
        normalized_token(component.get("ecosystem"), limit=40) == normalized_token(observed.ecosystem, limit=40)
        and normalized_token(component.get("vendor"), limit=160) == normalized_token(observed.publisher, limit=160)
        and normalized_token(component.get("normalized_name")) == normalized_token(observed.name)
        and _scope_applies(component.get("asset_platform"), observed.platforms)
        and _scope_applies(component.get("architecture"), observed.architectures)
    )


def resolve_product_identity(
    catalog: ProductMappingCatalog | None,
    component: Mapping[str, Any],
) -> dict[str, Any]:
    """The reviewed identity state of one observed component.

    Exact normalized publisher, name, ecosystem and platform scope only; no
    alias or similarity match is ever promoted to a reviewed identity.
    """

    covering = [item for item in (catalog.mappings if catalog else ()) if _covers(item, component)]
    reviewed = [item for item in covering if item.status == "reviewed"]
    products = {(item.canonical.vendor, item.canonical.product) for item in reviewed}
    if len(products) > 1:
        return {
            "state": "conflicted",
            "candidate_refs": sorted(item.ref for item in reviewed),
            "candidate_products": sorted(products),
            "catalog_version": catalog.catalog_version if catalog else None,
        }
    if reviewed:
        selected = max(reviewed, key=lambda item: (item.revision, item.mapping_id))
        return {
            "state": "reviewed",
            "vendor": selected.canonical.vendor,
            "product": selected.canonical.product,
            "mapping_ref": selected.ref,
            "source": selected.source,
            "reviewer_basis": selected.reviewer_basis,
            "reviewed_at": selected.reviewed_at,
            "catalog_version": catalog.catalog_version if catalog else None,
        }
    if covering:
        return {
            "state": "withdrawn",
            "candidate_refs": sorted(item.ref for item in covering),
            "candidate_products": sorted({(item.canonical.vendor, item.canonical.product) for item in covering}),
            "catalog_version": catalog.catalog_version if catalog else None,
        }
    return {"state": "unmapped", "catalog_version": catalog.catalog_version if catalog else None}


def apply_product_identities(
    components: Sequence[Mapping[str, Any]],
    catalog: ProductMappingCatalog | None,
) -> list[dict[str, Any]]:
    """Copies of ``components`` annotated with their reviewed product identity."""

    annotated = []
    for component in components:
        identity = resolve_product_identity(catalog, component)
        value = {**component, "product_identity": identity}
        if identity["state"] == "reviewed":
            value["reviewed_product"] = {
                "vendor": identity["vendor"],
                "product": identity["product"],
                "mapping_ref": identity["mapping_ref"],
            }
        elif identity["state"] in {"withdrawn", "conflicted"}:
            # Products once or partly reviewed for this observation. They stay
            # candidates: a pair that matched cannot silently become not affected.
            value["candidate_products"] = [list(item) for item in identity["candidate_products"]]
        annotated.append(value)
    return annotated


def reviewed_product_identifier(vendor: str, product: str, mapping_ref: str) -> str:
    return f"{REVIEWED_PRODUCT_PREFIX}{vendor}/{product}@{mapping_ref}"
