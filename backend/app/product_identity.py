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
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Mapping, Sequence

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from .component_intelligence import normalized_token, parse_purl, purl_identity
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
    package_identity: str | None = Field(default=None, max_length=512)
    exact_version: str | None = Field(default=None, min_length=1, max_length=160, pattern=r"^\S+$")
    aliases: tuple[str, ...] = Field(default=(), max_length=16)
    alias_cpe: str | None = Field(default=None, min_length=5, max_length=260)
    architecture_independent: bool = Field(default=False, strict=True)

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
    alias_digest: str | None = None
    alias_expiry: datetime | None = None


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
    serialized = document.model_dump(mode="json")
    for item, record in zip(document.mappings, serialized["mappings"], strict=True):
        if item.observed.architecture_independent:
            if item.observed.architectures or not item.observed.alias_cpe:
                raise ProductMappingError("architecture-independent alias conflicts with scope")
        else:
            record["observed"].pop("architecture_independent", None)
        if item.observed.alias_cpe is None:
            record["observed"].pop("alias_cpe", None)
        if not item.observed.aliases:
            record["observed"].pop("aliases", None)
        else:
            seen = {normalized_token(item.observed.name)}
            for alias in item.observed.aliases:
                token = normalized_token(alias)
                if (not alias.isprintable() or alias != alias.strip() or len(alias) > 160
                        or token in {"", "unknown", "na", "n-a", "none", "unspecified", "various"}
                        or token in seen or "*" in alias or "?" in alias):
                    raise ProductMappingError("ambiguous or invalid reviewed alias")
                seen.add(token)
        if item.observed.exact_version is None:
            record["observed"].pop("exact_version", None)
        package = item.observed.package_identity
        if package is None:
            # Keep all pre-existing catalog digests stable.
            record["observed"].pop("package_identity", None)
            continue
        parsed = parse_purl(package)
        if not parsed or parsed.ecosystem != item.observed.ecosystem or purl_identity(package) != package:
            raise ProductMappingError("expected a canonical versionless package identity in the observed ecosystem")
    canonical = json.dumps(serialized, sort_keys=True, separators=(",", ":")).encode()
    return ProductMappingCatalog(
        catalog_version=document.catalog_version,
        checksum=hashlib.sha256(canonical).hexdigest(),
        mappings=document.mappings,
    )


def _read_local(path: str | os.PathLike[str], limit: int) -> bytes:
    """Read a local regular file without following a final-component symlink."""

    candidate = Path(path)
    if not candidate.is_absolute():
        raise ProductMappingError("product mapping path must be absolute")
    try:
        descriptor, handle = _safe_open_read(candidate)
    except (CatalogPathError, CatalogValidationError) as exc:
        raise ProductMappingError("product mapping catalog could not be opened safely") from exc
    try:
        data = handle.read(limit + 1)
    finally:
        handle.close()
        os.close(descriptor)
    if len(data) > limit:
        raise ProductMappingError("mapping input too large")
    return data


def load_product_mappings(path: str | os.PathLike[str], *, environ: Mapping[str, str] | None = None) -> ProductMappingCatalog:
    from cryptography.exceptions import InvalidSignature

    data = _read_local(path, MAX_MAPPING_BYTES)
    catalog = parse_product_mappings(data)
    env = os.environ if environ is None else environ
    if not any(m.observed.alias_cpe for m in catalog.mappings) and not any(
        key.startswith("OPENASSETWATCH_ALIAS_") for key in env
    ):
        return catalog
    from .signed_aliases import verify_aliases

    try:
        digest, expiry = verify_aliases(
            lambda name, limit: _read_local(Path(path).parent / name, limit), env, data, catalog.mappings
        )
    except (ValueError, KeyError, TypeError, AttributeError, InvalidSignature, OSError, RecursionError) as exc:
        raise ProductMappingError("signed alias verification failed") from exc
    return replace(catalog, alias_digest=digest, alias_expiry=expiry)


def load_configured_product_mappings(
    environ: Mapping[str, str] | None = None,
) -> ProductMappingCatalog | None:
    """The configured reviewed catalog, or None when none is configured."""

    env = os.environ if environ is None else environ
    configured = env.get(PRODUCT_MAPPINGS_PATH_ENV, "").strip()
    if not configured and any(key.startswith("OPENASSETWATCH_ALIAS_") for key in env):
        raise ProductMappingError("alias verification requires a reviewed catalog")
    return load_product_mappings(configured, environ=environ) if configured else None


def _scope_applies(actual: Any, allowed: Sequence[str]) -> bool:
    if not allowed:
        return True
    value = normalized_token(actual, limit=80)
    return bool(value) and value in {normalized_token(item, limit=80) for item in allowed}


def _covers(item: ProductMapping, component: Mapping[str, Any]) -> bool:
    observed = item.observed
    if observed.exact_version is not None and component.get("normalized_version") != observed.exact_version:
        return False
    if observed.package_identity is not None and component.get("canonical_identifier") != observed.package_identity:
        return False
    name = normalized_token(component.get("normalized_name"))
    if name != normalized_token(observed.name):
        # Do not let punctuation folding, CPE wildcards or qualifier stripping
        # expand a reviewed display alias to another installer or channel.
        raw = component.get("name")
        if (not isinstance(raw, str) or not observed.aliases or name != normalized_token(raw)
                or not any(raw.casefold() == alias.casefold() for alias in observed.aliases)):
            return False
    return (
        normalized_token(component.get("ecosystem"), limit=40) == normalized_token(observed.ecosystem, limit=40)
        and normalized_token(component.get("vendor"), limit=160) == normalized_token(observed.publisher, limit=160)
        and _scope_applies(component.get("asset_platform"), observed.platforms)
        and _scope_applies(component.get("architecture"), observed.architectures)
    )


def resolve_product_identity(
    catalog: ProductMappingCatalog | None,
    component: Mapping[str, Any],
) -> dict[str, Any]:
    """The reviewed identity state of one observed component.

    Exact normalized publisher, name, ecosystem and platform scope only; no
    alias alone or similarity match is ever promoted to a reviewed identity.
    """

    covering = [item for item in (catalog.mappings if catalog else ()) if _covers(item, component)]
    if any(item.observed.alias_cpe for item in covering) and (
        not catalog or not catalog.alias_digest or not catalog.alias_expiry
        or datetime.now(timezone.utc) >= catalog.alias_expiry
    ):
        raise ProductMappingError("signed alias evidence unavailable")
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
            **({"alias_digest": catalog.alias_digest} if selected.observed.alias_cpe and catalog else {}),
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
        # A previous annotation cannot grant authority under a different catalog.
        value.pop("reviewed_product", None)
        value.pop("candidate_products", None)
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
