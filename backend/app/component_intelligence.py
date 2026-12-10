"""Deterministic normalization for software, packages, and firmware evidence."""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Literal, Mapping, Sequence
from urllib.parse import quote, unquote, urlsplit


COMPONENT_MODEL_VERSION = "oaw.components.v1"
MAX_COMPONENTS_PER_ASSET = 2_000
MAX_COMPONENT_NAME = 240
MAX_COMPONENT_VERSION = 160
MAX_COMPONENT_METADATA_FIELDS = 8
MAX_COMPONENT_EVIDENCE_IDS = 16
MAX_COMPONENT_FUTURE_SKEW = timedelta(minutes=5)
DEFAULT_COMPONENT_FRESH_HOURS = 72
DEFAULT_COMPONENT_STALE_HOURS = 24 * 30
# Registry views report what is installed, not separate installations: the same
# product and version seen in both views is one component present in both.
WINDOWS_REGISTRY_COLLECTION_SOURCES = frozenset(
    {"windows-uninstall-32", "windows-uninstall-64"}
)

ComponentType = Literal[
    "application",
    "operating-system-package",
    "library",
    "runtime",
    "driver",
    "firmware",
    "operating-system",
    "security-tool",
    "unknown",
]
FirmwareEvidenceType = Literal[
    "direct",
    "vendor-reported",
    "collector-reported",
    "inferred",
    "unknown",
]
NormalizationStatus = Literal[
    "normalized",
    "identity-uncertain",
    "version-unknown",
    "unsupported-ecosystem",
    "insufficient-firmware-evidence",
]

SUPPORTED_ECOSYSTEMS = frozenset(
    {
        "pypi",
        "npm",
        "maven",
        "nuget",
        "golang",
        "deb",
        "rpm",
        "alpine",
        "generic",
        "firmware",
        "operating-system",
    }
)
PURL_TYPES = {
    "pypi": "pypi",
    "npm": "npm",
    "maven": "maven",
    "nuget": "nuget",
    "golang": "golang",
    "deb": "deb",
    "rpm": "rpm",
    "alpine": "alpine",
    "generic": "generic",
}
COMPONENT_TYPE_ALIASES = {
    "app": "application",
    "application": "application",
    "package": "operating-system-package",
    "os-package": "operating-system-package",
    "operating-system-package": "operating-system-package",
    "library": "library",
    "runtime": "runtime",
    "driver": "driver",
    "firmware": "firmware",
    "os": "operating-system",
    "operating-system": "operating-system",
    "security-tool": "security-tool",
    "security_tool": "security-tool",
    "unknown": "unknown",
}
ECOSYSTEM_ALIASES = {
    "python": "pypi",
    "pypi": "pypi",
    "node": "npm",
    "nodejs": "npm",
    "npm": "npm",
    "java": "maven",
    "maven": "maven",
    "dotnet": "nuget",
    "nuget": "nuget",
    "go": "golang",
    "golang": "golang",
    "debian": "deb",
    "ubuntu": "deb",
    "dpkg": "deb",
    "deb": "deb",
    "redhat": "rpm",
    "rhel": "rpm",
    "fedora": "rpm",
    "centos": "rpm",
    "rpm": "rpm",
    "apk": "alpine",
    "alpine": "alpine",
    "application": "generic",
    "generic": "generic",
    "firmware": "firmware",
    "os": "operating-system",
    "operating-system": "operating-system",
}
FIRMWARE_EVIDENCE_TYPES = frozenset(
    {
        "direct",
        "vendor-reported",
        "collector-reported",
        "inferred",
        "unknown",
    }
)
SAFE_METADATA_FIELDS = frozenset(
    {
        "channel",
        "description",
        "edition",
        "install_state",
        "language",
        "release",
        "repository",
        "service_pack",
    }
)
_CONTROL_CHARACTER_RE = re.compile(r"[\x00-\x1f\x7f]")
_SAFE_IDENTIFIER_RE = re.compile(r"^[a-z0-9][a-z0-9._+~-]{0,239}$")
_SAFE_PURL_SEGMENT_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._+~-]{0,239}$"
)
_SAFE_ARCHITECTURE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,39}$")
_PURL_RE = re.compile(
    r"^pkg:(?P<type>[a-z][a-z0-9.+-]*)/"
    r"(?:(?P<namespace>[^@?#]+)/)?"
    r"(?P<name>[^@?#]+)"
    r"(?:@(?P<version>[^?#]+))?$"
)


class ComponentValidationError(ValueError):
    """Raised when component data exceeds a trust or boundedness contract."""


@dataclass(frozen=True)
class ParsedPurl:
    ecosystem: str
    namespace: str | None
    name: str
    version: str | None
    canonical: str


@dataclass(frozen=True)
class NormalizedComponent:
    component_id: str
    asset_id: str
    site_id: str
    component_type: ComponentType
    ecosystem: str
    namespace: str | None
    vendor: str | None
    name: str
    normalized_name: str
    version: str | None
    normalized_version: str | None
    architecture: str | None
    package_manager: str | None
    canonical_identifier: str | None
    cpe_hint: str | None
    install_scope: str
    source_type: str
    source_id: str
    firmware_evidence_type: FirmwareEvidenceType
    evidence_ids: tuple[str, ...]
    observed_at: datetime
    first_seen_at: datetime
    last_seen_at: datetime
    freshness: str
    confidence: float
    normalization_status: NormalizationStatus
    metadata: dict[str, str]
    inventory_complete: bool
    collection_source_id: str | None = None
    source_record_id: str | None = None
    evidence_method: str | None = None
    model_version: str = COMPONENT_MODEL_VERSION
    # Every native source record this component accounts for, as
    # (collection_source_id, source_record_id, evidence_method, record_count).
    # Projection-only: persisted rows and history snapshots are unchanged.
    source_records: tuple[tuple[str, str, str, int], ...] = ()
    # Windows registry installs only: the base component ID of the product, and
    # the same install under its other candidate identity (base or
    # version-qualified). The store picks one against persisted identities so
    # an existing component never moves to a different installed version.
    # Projection-only, like source_records.
    identity_family: str | None = None
    identity_alternate: NormalizedComponent | None = None
    # Windows registry sources this batch reports completely for the asset.
    complete_sources: frozenset[str] = frozenset()

    def as_dict(self) -> dict[str, Any]:
        data = asdict(self)
        for projection_only in (
            "source_records",
            "identity_family",
            "identity_alternate",
            "complete_sources",
        ):
            data.pop(projection_only)
        return data


@dataclass(frozen=True)
class ComponentSourceSnapshot:
    source_snapshot_id: str
    canonical_collection_id: str
    site_id: str
    asset_id: str
    agent_source_id: str
    collection_source_id: str
    platform: str
    collection_status: str
    observed_at: datetime
    record_count: int
    truncated: bool
    error_code: str | None
    limitations: tuple[str, ...]


def bounded_text(value: Any, *, limit: int = MAX_COMPONENT_NAME) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = " ".join(value.strip().split())
    if not cleaned or _CONTROL_CHARACTER_RE.search(cleaned):
        return ""
    return cleaned[:limit]


def normalized_token(value: Any, *, limit: int = MAX_COMPONENT_NAME) -> str:
    text = bounded_text(value, limit=limit).casefold()
    text = re.sub(r"[\s_/\\]+", "-", text)
    text = re.sub(r"[^a-z0-9.+~-]+", "-", text)
    return re.sub(r"-{2,}", "-", text).strip("-.")


def normalize_ecosystem(value: Any, *, component_type: str = "") -> str:
    candidate = normalized_token(value, limit=40)
    if not candidate:
        if component_type == "firmware":
            return "firmware"
        if component_type == "operating-system":
            return "operating-system"
        return "generic"
    return ECOSYSTEM_ALIASES.get(candidate, candidate)


def normalize_component_type(value: Any, *, ecosystem: str) -> ComponentType:
    candidate = normalized_token(value, limit=48)
    if candidate in COMPONENT_TYPE_ALIASES:
        return COMPONENT_TYPE_ALIASES[candidate]  # type: ignore[return-value]
    if ecosystem in {"deb", "rpm", "alpine"}:
        return "operating-system-package"
    if ecosystem == "firmware":
        return "firmware"
    if ecosystem == "operating-system":
        return "operating-system"
    return "application"


def normalize_version_text(value: Any) -> str | None:
    version = bounded_text(value, limit=MAX_COMPONENT_VERSION)
    if not version:
        return None
    if any(character.isspace() for character in version):
        version = " ".join(version.split())
    return version


def normalize_architecture(value: Any) -> str | None:
    architecture = normalized_token(value, limit=40)
    if architecture in {"x86-64", "x64"}:
        architecture = "amd64"
    elif architecture in {"aarch64"}:
        architecture = "arm64"
    if not architecture or not _SAFE_ARCHITECTURE_RE.fullmatch(architecture):
        return None
    return architecture


def _purl_segment(value: str) -> str:
    return quote(value, safe="._-~+")


def _canonical_purl_name(ecosystem: str, value: str) -> str | None:
    if not value or "/" in value or "\\" in value:
        return None
    if ecosystem == "pypi":
        value = re.sub(r"[-_.]+", "-", value).casefold()
    elif ecosystem in {"npm", "nuget", "deb", "rpm", "alpine"}:
        value = value.casefold()
    if not _SAFE_PURL_SEGMENT_RE.fullmatch(value):
        return None
    return value


def _canonical_purl_namespace(
    ecosystem: str,
    value: str | None,
) -> str | None:
    if not value:
        return None
    if ecosystem in {"pypi", "nuget"}:
        return None
    parts = value.split("/")
    if any(not part or part in {".", ".."} for part in parts):
        return None
    normalized: list[str] = []
    for index, part in enumerate(parts):
        if ecosystem == "npm" and index == 0 and part.startswith("@"):
            part = part[1:]
            if not part:
                return None
            part = "@" + part.casefold()
            if not _SAFE_PURL_SEGMENT_RE.fullmatch(part[1:]):
                return None
        else:
            if ecosystem in {"deb", "rpm", "alpine"}:
                part = part.casefold()
            if not _SAFE_PURL_SEGMENT_RE.fullmatch(part):
                return None
        normalized.append(part)
    return "/".join(normalized)


def build_purl(
    *,
    ecosystem: str,
    namespace: str | None,
    name: str,
    version: str | None = None,
) -> str | None:
    purl_type = PURL_TYPES.get(ecosystem)
    safe_name = _canonical_purl_name(ecosystem, name)
    safe_namespace = _canonical_purl_namespace(ecosystem, namespace)
    if not purl_type or not safe_name:
        return None
    if namespace and safe_namespace is None:
        return None
    path = (
        "/".join(_purl_segment(part) for part in safe_namespace.split("/"))
        + "/"
        if safe_namespace
        else ""
    )
    path += _purl_segment(safe_name)
    safe_version = normalize_version_text(version)
    if safe_version:
        path += "@" + quote(safe_version, safe="._+~:-")
    return f"pkg:{purl_type}/{path}"


def parse_purl(value: Any) -> ParsedPurl | None:
    raw = bounded_text(value, limit=600)
    if not raw or raw != raw.strip() or "?" in raw or "#" in raw:
        return None
    if re.search(r"%(?![0-9A-Fa-f]{2})", raw):
        return None
    match = _PURL_RE.fullmatch(raw)
    if not match:
        return None
    purl_type = match.group("type")
    if purl_type not in PURL_TYPES:
        return None
    ecosystem = PURL_TYPES[purl_type]
    namespace = unquote(match.group("namespace") or "")
    name = unquote(match.group("name") or "")
    version = unquote(match.group("version") or "") or None
    if "/" in name or "\\" in namespace or "\\" in name:
        return None
    safe_namespace = _canonical_purl_namespace(
        ecosystem,
        namespace or None,
    )
    if namespace and safe_namespace is None:
        return None
    safe_name = _canonical_purl_name(ecosystem, name)
    if safe_name is None:
        return None
    safe_version = normalize_version_text(version)
    canonical = build_purl(
        ecosystem=ecosystem,
        namespace=safe_namespace,
        name=safe_name,
        version=safe_version,
    )
    if canonical is None:
        return None
    return ParsedPurl(
        ecosystem=ecosystem,
        namespace=safe_namespace,
        name=safe_name,
        version=safe_version,
        canonical=canonical,
    )


def purl_identity(value: str | None) -> str | None:
    parsed = parse_purl(value)
    if parsed is None:
        return None
    return build_purl(
        ecosystem=parsed.ecosystem,
        namespace=parsed.namespace,
        name=parsed.name,
    )


def _utc(value: Any, *, received_at: datetime) -> datetime:
    if isinstance(value, datetime):
        candidate = value
    elif isinstance(value, str):
        try:
            candidate = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return received_at
    else:
        return received_at
    if candidate.tzinfo is None or candidate.utcoffset() is None:
        return received_at
    candidate = candidate.astimezone(timezone.utc)
    return min(candidate, received_at + MAX_COMPONENT_FUTURE_SKEW)


def component_freshness(observed_at: datetime, *, now: datetime) -> str:
    age = max(timedelta(0), now - observed_at)
    if age <= timedelta(hours=DEFAULT_COMPONENT_FRESH_HOURS):
        return "fresh"
    if age <= timedelta(hours=DEFAULT_COMPONENT_STALE_HOURS):
        return "aging"
    return "stale"


def _confidence(value: Any, *, default: float) -> float:
    if not isinstance(value, (int, float)) or not math.isfinite(float(value)):
        return default
    return max(0.0, min(float(value), 1.0))


def _source_context(
    payload: Mapping[str, Any],
    *,
    asset: Mapping[str, Any],
    source_authenticated: bool,
) -> tuple[str, str, bool]:
    declared_type = normalized_token(payload.get("sensor_type"), limit=64)
    observation_source = normalized_token(
        payload.get("observation_source"),
        limit=64,
    )
    source_id = bounded_text(
        payload.get("sensor_id")
        or payload.get("agent_id")
        or asset.get("source_agent_id"),
        limit=160,
    )
    if not source_authenticated:
        return "untrusted-ingestion", "untrusted-local-inventory", False
    if declared_type in {"endpoint-collector", "endpoint-agent", "collector"}:
        return "endpoint-collector", source_id or "endpoint-source", True
    if declared_type == "passive-network-sensor":
        return "passive-network-sensor", source_id or "passive-source", False
    if declared_type == "connector":
        return "reviewed-connector", source_id or "connector-source", True
    if observation_source in {"endpoint-inventory", "local-inventory"}:
        return "connector", source_id or "connector-source", False
    if observation_source == "passive-network":
        return "passive-network-sensor", source_id or "passive-source", False
    return "connector", source_id or "connector-source", False


def _component_entries(asset: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    metadata = asset.get("metadata")
    metadata = metadata if isinstance(metadata, Mapping) else {}
    values: list[Mapping[str, Any]] = []
    for container in (asset, metadata):
        for field_name, default_type in (
            ("components", None),
            ("software", "application"),
            ("packages", "operating-system-package"),
            ("firmware", "firmware"),
        ):
            entries = container.get(field_name)
            if isinstance(entries, Mapping) and field_name == "firmware":
                entries = [entries]
            if not isinstance(entries, list):
                continue
            for entry in entries[:MAX_COMPONENTS_PER_ASSET]:
                if isinstance(entry, Mapping):
                    values.append(
                        {**entry, "_default_component_type": default_type}
                    )
                elif isinstance(entry, str):
                    values.append(
                        {
                            "name": entry,
                            "_default_component_type": default_type,
                        }
                    )
                if len(values) >= MAX_COMPONENTS_PER_ASSET:
                    return values
    return values


def _safe_metadata(value: Any) -> dict[str, str]:
    if not isinstance(value, Mapping):
        return {}
    result: dict[str, str] = {}
    for key in sorted(SAFE_METADATA_FIELDS):
        text = bounded_text(value.get(key), limit=160)
        if text:
            result[key] = text
        if len(result) >= MAX_COMPONENT_METADATA_FIELDS:
            break
    return result


def _evidence_ids(
    entry: Mapping[str, Any],
    *,
    site_id: str,
    asset_id: str,
    source_id: str,
    identity: str,
    observed_at: datetime,
    prefix: str = "cpe_",
) -> tuple[str, ...]:
    supplied = entry.get("evidence_ids")
    values: list[str] = []
    claims: list[str] = []
    if isinstance(supplied, Sequence) and not isinstance(supplied, (str, bytes)):
        for value in supplied[:MAX_COMPONENT_EVIDENCE_IDS]:
            candidate = bounded_text(value, limit=80)
            if re.fullmatch(r"[a-z][a-z0-9_-]{3,79}", candidate):
                claims.append(candidate)
    for claim in claims or ["server-observation"]:
        canonical = "\x00".join(
            (
                site_id,
                asset_id,
                source_id,
                identity,
                claim,
            )
        )
        values.append(
            prefix
            + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]
        )
    return tuple(dict.fromkeys(values))


def component_id_for(
    *,
    site_id: str,
    asset_id: str,
    identity: str,
    architecture: str | None,
    install_scope: str,
) -> str:
    canonical = "\x00".join(
        (
            site_id,
            asset_id,
            identity.casefold(),
            architecture or "",
            install_scope,
        )
    )
    return "cmp_" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


def _normalized_component(
    entry: Mapping[str, Any],
    *,
    site_id: str,
    asset_id: str,
    source_type: str,
    source_id: str,
    direct_source: bool,
    received_at: datetime,
    default_observed_at: Any,
    default_confidence: float,
    inventory_complete: bool,
    identity_variant: str | None = None,
) -> NormalizedComponent | None:
    raw_purl = entry.get("purl") or entry.get("package_url")
    parsed_purl = parse_purl(raw_purl)
    initial_type = (
        entry.get("component_type")
        or entry.get("type")
        or entry.get("_default_component_type")
        or ""
    )
    ecosystem = (
        parsed_purl.ecosystem
        if parsed_purl
        else normalize_ecosystem(
            entry.get("ecosystem") or entry.get("package_manager"),
            component_type=normalized_token(initial_type, limit=48),
        )
    )
    component_type = normalize_component_type(initial_type, ecosystem=ecosystem)
    raw_name = (
        entry.get("name")
        or entry.get("product")
        or entry.get("package")
        or (parsed_purl.name if parsed_purl else None)
    )
    name = bounded_text(raw_name)
    normalized_name = normalized_token(
        parsed_purl.name if parsed_purl else name
    )
    if not name or not normalized_name:
        return None
    raw_namespace = entry.get("namespace") or (
        parsed_purl.namespace if parsed_purl else None
    )
    namespace = (
        parsed_purl.namespace
        if parsed_purl
        else _canonical_purl_namespace(
            ecosystem,
            bounded_text(raw_namespace, limit=160) or None,
        )
    )
    vendor = bounded_text(
        entry.get("vendor") or entry.get("manufacturer"),
        limit=160,
    ) or None
    if component_type == "firmware" and not vendor and namespace:
        vendor = namespace
    version = normalize_version_text(
        entry.get("version")
        or entry.get("firmware_version")
        or (parsed_purl.version if parsed_purl else None)
    )
    architecture = normalize_architecture(entry.get("architecture"))
    package_manager = normalized_token(entry.get("package_manager"), limit=48)
    package_manager = package_manager or None
    install_scope = normalized_token(
        entry.get("install_scope") or entry.get("scope") or "system",
        limit=40,
    ) or "system"

    canonical_identifier = (
        purl_identity(parsed_purl.canonical)
        if parsed_purl
        else build_purl(
            ecosystem=ecosystem,
            namespace=namespace,
            name=name,
        )
        if ecosystem not in {"generic", "firmware", "operating-system"}
        else None
    )
    reviewed_cpe = bool(entry.get("cpe_reviewed"))
    cpe_hint = (
        bounded_text(entry.get("cpe_hint") or entry.get("cpe"), limit=500)
        if reviewed_cpe
        else ""
    ) or None
    declared_firmware_evidence = normalized_token(
        entry.get("firmware_evidence_type")
        or entry.get("evidence_type"),
        limit=40,
    )
    if component_type == "firmware":
        if declared_firmware_evidence not in FIRMWARE_EVIDENCE_TYPES:
            declared_firmware_evidence = (
                "collector-reported" if direct_source else "inferred"
            )
        if not direct_source and declared_firmware_evidence in {
            "direct",
            "collector-reported",
        }:
            declared_firmware_evidence = "inferred"
    else:
        declared_firmware_evidence = "unknown"
    firmware_evidence_type: FirmwareEvidenceType = declared_firmware_evidence  # type: ignore[assignment]

    observed_at = _utc(
        entry.get("observed_at") or default_observed_at,
        received_at=received_at,
    )
    identity = canonical_identifier or "\x1f".join(
        (
            ecosystem,
            normalized_token(vendor, limit=160),
            namespace or "",
            normalized_name,
        )
    )
    if identity_variant is not None:
        identity = "\x1f".join((identity, "installed-version", identity_variant))
    evidence_ids = _evidence_ids(
        entry,
        site_id=site_id,
        asset_id=asset_id,
        source_id=source_id,
        identity=identity,
        observed_at=observed_at,
    )
    confidence = _confidence(
        entry.get("confidence"),
        default=default_confidence if direct_source else min(default_confidence, 0.55),
    )
    collection_source_id = bounded_text(
        entry.get("collection_source_id"), limit=64
    ) or None
    if collection_source_id and not re.fullmatch(
        r"[a-z0-9][a-z0-9._-]{0,63}", collection_source_id
    ):
        collection_source_id = None
    source_record_id = bounded_text(
        entry.get("source_record_id"), limit=240
    ) or None
    evidence_method = bounded_text(entry.get("evidence_method"), limit=64) or None
    if evidence_method and not re.fullmatch(
        r"[a-z0-9][a-z0-9._-]{0,63}", evidence_method
    ):
        evidence_method = None
    if not all((collection_source_id, source_record_id, evidence_method)):
        collection_source_id = source_record_id = evidence_method = None
    else:
        # A Windows registry key can survive an in-place upgrade, so its
        # observations are cited per installed version (cpv_). Existing cpe_
        # citations keep their meaning; other platforms are unchanged.
        version_specific = collection_source_id in WINDOWS_REGISTRY_COLLECTION_SOURCES
        evidence_ids = _evidence_ids(
            entry,
            site_id=site_id,
            asset_id=asset_id,
            source_id=source_id,
            identity="\x1f".join(
                (
                    identity,
                    collection_source_id,
                    source_record_id,
                    evidence_method,
                    *(("installed-version", version or "") if version_specific else ()),
                )
            ),
            observed_at=observed_at,
            prefix="cpv_" if version_specific else "cpe_",
        )
    if ecosystem not in SUPPORTED_ECOSYSTEMS:
        status: NormalizationStatus = "unsupported-ecosystem"
    elif component_type == "firmware" and (
        not vendor
        or not version
        or firmware_evidence_type in {"inferred", "unknown"}
    ):
        status = "insufficient-firmware-evidence"
    elif not version:
        status = "version-unknown"
    elif component_type == "firmware":
        status = "normalized"
    elif canonical_identifier is None or (
        ecosystem == "generic" and not vendor and not namespace
    ):
        status = "identity-uncertain"
    else:
        status = "normalized"
    component_id = component_id_for(
        site_id=site_id,
        asset_id=asset_id,
        identity=identity,
        architecture=architecture,
        install_scope=install_scope,
    )
    return NormalizedComponent(
        component_id=component_id,
        asset_id=asset_id,
        site_id=site_id,
        component_type=component_type,
        ecosystem=ecosystem,
        namespace=namespace,
        vendor=vendor,
        name=name,
        normalized_name=normalized_name,
        version=version,
        normalized_version=version,
        architecture=architecture,
        package_manager=package_manager,
        canonical_identifier=canonical_identifier,
        cpe_hint=cpe_hint,
        install_scope=install_scope,
        source_type=source_type,
        source_id=source_id,
        firmware_evidence_type=firmware_evidence_type,
        evidence_ids=evidence_ids,
        observed_at=observed_at,
        first_seen_at=observed_at,
        last_seen_at=observed_at,
        freshness=component_freshness(observed_at, now=received_at),
        confidence=confidence,
        normalization_status=status,
        metadata=_safe_metadata(entry.get("metadata")),
        inventory_complete=inventory_complete,
        collection_source_id=collection_source_id,
        source_record_id=source_record_id,
        evidence_method=evidence_method,
    )


def component_source_snapshots_for_asset(
    *,
    asset: Mapping[str, Any],
    payload: Mapping[str, Any],
    received_at: datetime,
    source_authenticated: bool,
    canonical_collection_id: str | None,
) -> tuple[ComponentSourceSnapshot, ...]:
    """Build server-owned source snapshots only for bound endpoint input."""

    if not canonical_collection_id or not re.fullmatch(
        r"col_[0-9a-f]{32}", canonical_collection_id
    ):
        return ()
    site_id = bounded_text(asset.get("site_id"), limit=128)
    asset_id = bounded_text(asset.get("asset_id"), limit=160)
    source_type, agent_source_id, direct_source = _source_context(
        payload,
        asset=asset,
        source_authenticated=source_authenticated,
    )
    raw_sources = payload.get("software_sources")
    if (
        not site_id
        or not asset_id
        or source_type != "endpoint-collector"
        or not direct_source
        or not isinstance(raw_sources, Sequence)
        or isinstance(raw_sources, (str, bytes, bytearray))
    ):
        return ()
    component_counts: dict[str, int] = {}
    for entry in _component_entries(asset):
        source_id = bounded_text(entry.get("collection_source_id"), limit=64)
        if source_id:
            component_counts[source_id] = component_counts.get(source_id, 0) + 1
    snapshots: list[ComponentSourceSnapshot] = []
    for raw in raw_sources[:8]:
        if not isinstance(raw, Mapping):
            continue
        collection_source_id = bounded_text(raw.get("source_id"), limit=64)
        platform = bounded_text(raw.get("platform"), limit=32)
        status = bounded_text(raw.get("status"), limit=16)
        if (
            not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", collection_source_id)
            or platform not in {"windows", "linux", "darwin"}
            or status not in {"complete", "partial", "unsupported", "failed"}
        ):
            continue
        observed_at = _utc(raw.get("observed_at"), received_at=received_at)
        digest = hashlib.sha256(
            "\x00".join(
                (
                    canonical_collection_id,
                    site_id,
                    asset_id,
                    agent_source_id,
                    collection_source_id,
                )
            ).encode("utf-8")
        ).hexdigest()[:32]
        error_code = bounded_text(raw.get("error_code"), limit=80) or None
        raw_limitations = raw.get("limitations")
        limitations = tuple(
            dict.fromkeys(
                bounded_text(value, limit=120)
                for value in (
                    raw_limitations
                    if isinstance(raw_limitations, Sequence)
                    and not isinstance(raw_limitations, (str, bytes, bytearray))
                    else ()
                )[:8]
                if bounded_text(value, limit=120)
            )
        )
        snapshots.append(
            ComponentSourceSnapshot(
                source_snapshot_id=f"css_{digest}",
                canonical_collection_id=canonical_collection_id,
                site_id=site_id,
                asset_id=asset_id,
                agent_source_id=agent_source_id,
                collection_source_id=collection_source_id,
                platform=platform,
                collection_status=status,
                observed_at=observed_at,
                record_count=component_counts.get(collection_source_id, 0),
                truncated=bool(raw.get("truncated")),
                error_code=error_code,
                limitations=limitations,
            )
        )
    return tuple(snapshots)


def normalize_components_for_asset(
    *,
    asset: Mapping[str, Any],
    payload: Mapping[str, Any],
    received_at: datetime,
    source_authenticated: bool,
) -> tuple[NormalizedComponent, ...]:
    """Normalize one asset's bounded component evidence without active probing."""

    site_id = bounded_text(asset.get("site_id"), limit=128)
    asset_id = bounded_text(asset.get("asset_id"), limit=160)
    if not site_id or not asset_id:
        return ()
    source_type, source_id, direct_source = _source_context(
        payload,
        asset=asset,
        source_authenticated=source_authenticated,
    )
    complete_requested = bool(
        payload.get("component_inventory_complete")
        or payload.get("inventory_complete")
        or asset.get("component_inventory_complete")
    )
    inventory_complete = complete_requested and direct_source
    default_confidence = _confidence(payload.get("confidence"), default=0.8)

    def normalize(
        entry: Mapping[str, Any], identity_variant: str | None = None
    ) -> NormalizedComponent | None:
        return _normalized_component(
            entry,
            site_id=site_id,
            asset_id=asset_id,
            source_type=source_type,
            source_id=source_id,
            direct_source=direct_source,
            received_at=received_at,
            default_observed_at=(
                asset.get("observed_at")
                or payload.get("observed_at")
                or payload.get("collected_at")
            ),
            default_confidence=default_confidence,
            inventory_complete=inventory_complete,
            identity_variant=identity_variant,
        )

    components: dict[str, NormalizedComponent] = {}
    native_groups: dict[str, list[tuple[Mapping[str, Any], NormalizedComponent]]] = {}
    for entry in _component_entries(asset):
        component = normalize(entry)
        if component is None:
            continue
        if component.collection_source_id:
            native_groups.setdefault(component.component_id, []).append(
                (entry, component)
            )
            continue
        _keep_preferred(components, component)
    complete_sources = _complete_windows_sources(payload) if direct_source else frozenset()
    for group in native_groups.values():
        for component in _resolve_native_group(group, normalize=normalize):
            if component.identity_alternate is not None:
                component = replace(
                    component,
                    complete_sources=complete_sources,
                    identity_alternate=replace(
                        component.identity_alternate, complete_sources=complete_sources
                    ),
                )
            _keep_preferred(components, component)
    return tuple(components.values())


def _complete_windows_sources(payload: Mapping[str, Any]) -> frozenset[str]:
    """Windows registry views this batch declares complete, untruncated and error-free."""

    raw_sources = payload.get("software_sources")
    if not isinstance(raw_sources, Sequence) or isinstance(
        raw_sources, (str, bytes, bytearray)
    ):
        return frozenset()
    return frozenset(
        str(raw.get("source_id"))
        for raw in raw_sources[:8]
        if isinstance(raw, Mapping)
        and raw.get("source_id") in WINDOWS_REGISTRY_COLLECTION_SOURCES
        and raw.get("status") == "complete"
        and not raw.get("truncated")
        and not raw.get("error_code")
    )


def _keep_preferred(
    components: dict[str, NormalizedComponent],
    component: NormalizedComponent,
) -> None:
    existing = components.get(component.component_id)
    if existing is None or _preference(component) > _preference(existing):
        components[component.component_id] = component


def _preference(component: NormalizedComponent) -> tuple[Any, ...]:
    return (component.observed_at, component.confidence, component.evidence_ids)


def _resolve_native_group(
    group: Sequence[tuple[Mapping[str, Any], NormalizedComponent]],
    *,
    normalize: Any,
) -> list[NormalizedComponent]:
    """Resolve native records that share one base component identity.

    Records with the same version are one observation, present in every source
    that reported it. Concurrent Windows registry installs of different
    versions stay distinct: without persisted state the highest version takes
    the base identity and each other version an additive version-qualified
    identity. Every Windows install carries both candidate identities so the
    store can keep already persisted assignments (resolve_native_identities).
    Other platforms keep their established single-component behavior, so a
    multi-version collision there still fails closed at source accounting.
    """

    by_version: dict[str, list[tuple[Mapping[str, Any], NormalizedComponent]]] = {}
    for entry, component in group:
        by_version.setdefault((component.version or "").casefold(), []).append(
            (entry, component)
        )
    windows = all(
        component.collection_source_id in WINDOWS_REGISTRY_COLLECTION_SOURCES
        for _, component in group
    )
    if not windows:
        return [_merge_equivalent([c for _, c in members]) for members in by_version.values()]
    base_version = _highest_version(group[0][1].ecosystem, by_version)
    resolved: list[NormalizedComponent] = []
    for version, members in by_version.items():
        base_form = _merge_equivalent([c for _, c in members])
        variants = [normalize(entry, version) for entry, _ in members]
        variant_form = _merge_equivalent([c for c in variants if c is not None])
        chosen, other = (
            (base_form, variant_form)
            if version == base_version
            else (variant_form, base_form)
        )
        family = base_form.component_id
        resolved.append(
            replace(
                chosen,
                identity_family=family,
                identity_alternate=replace(other, identity_family=family),
            )
        )
    return resolved


def _merge_equivalent(members: Sequence[NormalizedComponent]) -> NormalizedComponent:
    winner = max(members, key=_preference)
    by_source: dict[str, list[NormalizedComponent]] = {}
    for member in members:
        by_source.setdefault(str(member.collection_source_id), []).append(member)
    records = []
    for collection_source_id in sorted(by_source):
        representative = min(
            by_source[collection_source_id], key=lambda item: str(item.source_record_id)
        )
        records.append(
            (
                collection_source_id,
                str(representative.source_record_id),
                str(representative.evidence_method),
                len(by_source[collection_source_id]),
            )
        )
    return replace(winner, source_records=tuple(records))


def _highest_version(ecosystem: str, versions: Mapping[str, Any]) -> str:
    from .version_intelligence import compare_versions

    candidates = sorted(versions)
    best = candidates[0]
    for candidate in candidates[1:]:
        comparison = compare_versions(ecosystem, candidate, best)
        if comparison.status != "supported" or comparison.order is None:
            return candidates[-1]
        if comparison.order > 0:
            best = candidate
    return best


def native_source_records(
    component: NormalizedComponent,
) -> tuple[tuple[str, str, str, int], ...]:
    """Return the native source records a component accounts for."""

    if component.source_records:
        return component.source_records
    if not component.collection_source_id:
        return ()
    return (
        (
            component.collection_source_id,
            str(component.source_record_id),
            str(component.evidence_method),
            1,
        ),
    )


def native_source_record_accounting(
    components: Sequence[NormalizedComponent],
) -> dict[tuple[str, str, str, str], int]:
    """Count source records represented per (site, asset, agent, source) scope."""

    accounting: dict[tuple[str, str, str, str], int] = {}
    for component in components:
        for collection_source_id, _, _, count in native_source_records(component):
            scope = (
                component.site_id,
                component.asset_id,
                component.source_id,
                collection_source_id,
            )
            accounting[scope] = accounting.get(scope, 0) + count
    return accounting


def _identity_forms(
    component: NormalizedComponent,
) -> tuple[NormalizedComponent, NormalizedComponent]:
    alternate = component.identity_alternate
    if alternate is None:
        return component, component
    if component.component_id == component.identity_family:
        return component, alternate
    return alternate, component


def native_identity_candidates(
    components: Sequence[NormalizedComponent],
) -> frozenset[str]:
    """Return every component ID a Windows install could be persisted under."""

    candidates: set[str] = set()
    for component in components:
        if component.identity_family and component.identity_alternate is not None:
            candidates.update(
                form.component_id for form in _identity_forms(component)
            )
    return frozenset(candidates)


def resolve_native_identities(
    components: Sequence[NormalizedComponent],
    persisted_versions: Mapping[str, str | None],
    source_presence: Mapping[str, frozenset[tuple[str, str, bool]]] | None = None,
) -> tuple[NormalizedComponent, ...]:
    """Keep persisted Windows install identities stable.

    ``persisted_versions`` maps already persisted component IDs among
    ``native_identity_candidates`` to their stored version, and
    ``source_presence`` maps them to their stored presence as
    ``(agent_source_id, collection_source_id, active)``. An install that
    already has a version-qualified component keeps it, and the base component
    stays with the version it already describes, so findings and evidence
    never move to a different installed version. A version without a
    persisted identity takes a persisted base component only as an in-place
    change reported by the same authenticated agent that holds all of its
    presence: every view where that agent still has it present must report
    this version in a complete snapshot. Partial, failed or omitted coverage,
    or another agent's presence, cannot transfer it. Otherwise the version
    takes its version-qualified identity. The result is a fixpoint: resolving
    again after persisting it returns the same identities.
    """

    source_presence = source_presence or {}

    families: dict[str, list[tuple[int, NormalizedComponent]]] = {}
    resolved = list(components)
    for index, component in enumerate(components):
        if component.identity_family and component.identity_alternate is not None:
            families.setdefault(component.identity_family, []).append(
                (index, component)
            )
    for family, members in families.items():
        forms = {
            (component.version or "").casefold(): (index, *_identity_forms(component))
            for index, component in members
        }
        variant_versions = {
            version
            for version, (_, _, variant_form) in forms.items()
            if variant_form.component_id in persisted_versions
        }
        open_versions = [version for version in forms if version not in variant_versions]
        held = (
            (persisted_versions[family] or "").casefold()
            if family in persisted_versions
            else None
        )
        if held is not None and held in open_versions:
            base_version: str | None = held
        elif open_versions:
            base_version = _highest_version(
                members[0][1].ecosystem, dict.fromkeys(open_versions)
            )
            if held is not None:
                _, candidate, _ = forms[base_version]
                agent = candidate.source_id
                presence = source_presence.get(family, frozenset())
                covered = {
                    (agent, record[0])
                    for record in native_source_records(candidate)
                    if record[0] in candidate.complete_sources
                }
                if any(holder != agent for holder, _, _ in presence) or not {
                    (holder, view) for holder, view, active in presence if active
                } <= covered:
                    base_version = None
        else:
            base_version = None
        for version, (index, base_form, variant_form) in forms.items():
            chosen, other = (
                (base_form, variant_form)
                if version == base_version
                else (variant_form, base_form)
            )
            resolved[index] = replace(
                chosen,
                identity_family=family,
                identity_alternate=replace(other, identity_alternate=None),
            )
    return tuple(resolved)


def complete_component_inventory_scope(
    *,
    asset: Mapping[str, Any],
    payload: Mapping[str, Any],
    received_at: datetime,
    source_authenticated: bool,
) -> tuple[str, str, str, datetime] | None:
    """Return a trusted complete-inventory scope, never a client-only claim."""

    site_id = bounded_text(asset.get("site_id"), limit=128)
    asset_id = bounded_text(asset.get("asset_id"), limit=160)
    source_type, source_id, direct_source = _source_context(
        payload,
        asset=asset,
        source_authenticated=source_authenticated,
    )
    complete_requested = bool(
        payload.get("component_inventory_complete")
        or payload.get("inventory_complete")
        or asset.get("component_inventory_complete")
    )
    if (
        not site_id
        or not asset_id
        or not source_id
        or source_type != "endpoint-collector"
        or not direct_source
        or not complete_requested
    ):
        return None
    observed_at = _utc(
        asset.get("observed_at")
        or payload.get("observed_at")
        or payload.get("collected_at"),
        received_at=received_at,
    )
    return site_id, asset_id, source_id, observed_at


def normalize_component_payload(
    *,
    payload: Mapping[str, Any],
    site_id: str,
    received_at: datetime,
    source_authenticated: bool,
) -> tuple[NormalizedComponent, ...]:
    """Normalize all component evidence from an accepted local inventory payload."""

    raw_assets = payload.get("assets")
    if not isinstance(raw_assets, list):
        return ()
    normalized: list[NormalizedComponent] = []
    for index, raw_asset in enumerate(raw_assets[:50_000]):
        if not isinstance(raw_asset, Mapping):
            continue
        asset_id = bounded_text(
            raw_asset.get("asset_id")
            or raw_asset.get("hostname")
            or raw_asset.get("mac")
            or raw_asset.get("primary_ip"),
            limit=160,
        )
        if not asset_id:
            asset_id = f"observed-{index + 1}"
        asset = {
            **raw_asset,
            "site_id": site_id,
            "asset_id": asset_id,
            "source_agent_id": payload.get("sensor_id")
            or payload.get("agent_id"),
            "metadata": raw_asset,
        }
        normalized.extend(
            normalize_components_for_asset(
                asset=asset,
                payload=payload,
                received_at=received_at,
                source_authenticated=source_authenticated,
            )
        )
    return tuple(normalized)


def validate_reference_url(value: Any) -> str | None:
    """Validate a non-fetching advisory reference URL for bounded display."""

    url = bounded_text(value, limit=500)
    if not url:
        return None
    parsed = urlsplit(url)
    if parsed.scheme not in {"https", "http"} or not parsed.hostname:
        return None
    if parsed.username or parsed.password or parsed.fragment:
        return None
    return url
