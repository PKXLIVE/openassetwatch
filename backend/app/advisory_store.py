"""Versioned local advisory catalog persistence."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Literal, Sequence
from uuid import uuid4

from sqlalchemy import bindparam, text

from .advisory_catalog import AdvisoryCatalog
from .component_intelligence import normalized_token, purl_identity


ADVISORY_SCHEMA_SQL = (
    """
    CREATE TABLE IF NOT EXISTS advisory_catalog_imports (
        import_id TEXT PRIMARY KEY,
        catalog_version TEXT NOT NULL,
        source TEXT NOT NULL,
        source_version TEXT NOT NULL,
        source_license TEXT NOT NULL,
        provenance TEXT NOT NULL,
        checksum TEXT NOT NULL,
        generated_at TIMESTAMPTZ NOT NULL,
        imported_at TIMESTAMPTZ NOT NULL,
        advisory_count INTEGER NOT NULL,
        status TEXT NOT NULL,
        CHECK (status IN ('completed', 'failed')),
        UNIQUE (source, catalog_version, checksum)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS advisories (
        advisory_id TEXT PRIMARY KEY,
        source TEXT NOT NULL,
        source_record_id TEXT NOT NULL,
        source_version TEXT NOT NULL,
        title TEXT NOT NULL,
        summary TEXT NOT NULL,
        severity TEXT NOT NULL,
        cvss DOUBLE PRECISION,
        known_exploited BOOLEAN NOT NULL DEFAULT FALSE,
        published_at TIMESTAMPTZ NOT NULL,
        modified_at TIMESTAMPTZ NOT NULL,
        withdrawn_at TIMESTAMPTZ,
        current BOOLEAN NOT NULL DEFAULT TRUE,
        catalog_import_id TEXT NOT NULL
            REFERENCES advisory_catalog_imports(import_id),
        checksum TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        UNIQUE (source, source_record_id),
        CHECK (severity IN ('critical', 'high', 'medium', 'low', 'informational')),
        CHECK (cvss IS NULL OR (cvss >= 0.0 AND cvss <= 10.0))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS advisory_aliases (
        advisory_id TEXT NOT NULL
            REFERENCES advisories(advisory_id) ON DELETE CASCADE,
        alias TEXT NOT NULL,
        PRIMARY KEY (advisory_id, alias)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS advisory_affected_components (
        affected_id TEXT PRIMARY KEY,
        advisory_id TEXT NOT NULL
            REFERENCES advisories(advisory_id) ON DELETE CASCADE,
        ecosystem TEXT NOT NULL,
        namespace TEXT,
        vendor TEXT,
        name TEXT NOT NULL,
        normalized_name TEXT NOT NULL,
        canonical_identifier TEXT,
        exact_versions_json JSONB NOT NULL DEFAULT '[]'::jsonb,
        fixed_versions_json JSONB NOT NULL DEFAULT '[]'::jsonb,
        architectures_json JSONB NOT NULL DEFAULT '[]'::jsonb,
        platforms_json JSONB NOT NULL DEFAULT '[]'::jsonb
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS advisory_version_ranges (
        range_id TEXT PRIMARY KEY,
        affected_id TEXT NOT NULL
            REFERENCES advisory_affected_components(affected_id) ON DELETE CASCADE,
        ordinal INTEGER NOT NULL,
        introduced TEXT,
        introduced_unbounded BOOLEAN NOT NULL DEFAULT FALSE,
        introduced_inclusive BOOLEAN NOT NULL DEFAULT TRUE,
        fixed TEXT,
        fixed_inclusive BOOLEAN NOT NULL DEFAULT FALSE,
        last_affected TEXT,
        last_affected_inclusive BOOLEAN NOT NULL DEFAULT TRUE,
        UNIQUE (affected_id, ordinal)
    )
    """,
    "ALTER TABLE advisory_version_ranges ADD COLUMN IF NOT EXISTS introduced_unbounded BOOLEAN NOT NULL DEFAULT FALSE",
    """
    CREATE TABLE IF NOT EXISTS advisory_references (
        advisory_id TEXT NOT NULL
            REFERENCES advisories(advisory_id) ON DELETE CASCADE,
        ordinal INTEGER NOT NULL,
        reference_type TEXT NOT NULL,
        reference_url TEXT NOT NULL,
        PRIMARY KEY (advisory_id, ordinal)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_advisories_current_severity ON advisories (current, withdrawn_at, severity, modified_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_advisories_known_exploited ON advisories (known_exploited, current) WHERE known_exploited = TRUE",
    "CREATE INDEX IF NOT EXISTS idx_advisory_aliases_alias ON advisory_aliases (alias)",
    "CREATE INDEX IF NOT EXISTS idx_advisory_affected_identity ON advisory_affected_components (ecosystem, canonical_identifier) WHERE canonical_identifier IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS idx_advisory_affected_name ON advisory_affected_components (ecosystem, normalized_name, vendor)",
    "CREATE INDEX IF NOT EXISTS idx_advisory_ranges_affected ON advisory_version_ranges (affected_id, ordinal)",
    "CREATE INDEX IF NOT EXISTS idx_catalog_imports_imported ON advisory_catalog_imports (imported_at DESC)",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_catalog_imports_source_version_checksum_ci ON advisory_catalog_imports (LOWER(source), catalog_version, checksum)",
)
MAX_ADVISORY_MATCH_ROWS = 200_001


def ensure_advisory_schema(connection: Any) -> None:
    """Temporary compatibility seam; versioned migrations own durable DDL."""

    from .schema_migrations import ensure_schema_ready

    ensure_schema_ready(connection.engine)


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, default=str)


def _json_value(value: Any, default: Any) -> Any:
    if isinstance(value, (dict, list)):
        return value
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return default
    return default


def advisory_id_for(*, source: str, source_record_id: str) -> str:
    canonical = "\x00".join((source.casefold(), source_record_id.casefold()))
    return "adv_" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


def affected_id_for(
    *,
    advisory_id: str,
    ecosystem: str,
    identity: str,
    ordinal: int,
) -> str:
    canonical = "\x00".join((advisory_id, ecosystem, identity, str(ordinal)))
    return "aff_" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


def _record_checksum(record: Any) -> str:
    data = json.dumps(
        record.model_dump(mode="json"),
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def import_catalog(
    connection: Any,
    *,
    catalog: AdvisoryCatalog,
    checksum: str,
    imported_at: datetime | None = None,
    reactivate_existing: bool = False,
) -> dict[str, Any]:
    """Atomically replace one source's reviewed catalog snapshot."""

    imported = (imported_at or datetime.now(timezone.utc)).astimezone(
        timezone.utc
    )
    import_id = "aimp_" + uuid4().hex
    source = catalog.source.name
    connection.execute(
        text(
            """
            SELECT pg_advisory_xact_lock(
                hashtext('openassetwatch-advisory-catalog')::bigint
            )
            """
        )
    )
    existing = connection.execute(
        text(
            """
            SELECT import_id
            FROM advisory_catalog_imports
            WHERE LOWER(source) = LOWER(:source)
              AND catalog_version = :catalog_version
              AND checksum = :checksum
              AND status = 'completed'
            """
        ),
        {
            "source": source,
            "catalog_version": catalog.catalog_version,
            "checksum": checksum,
        },
    ).scalar_one_or_none()
    if existing and not reactivate_existing:
        return {
            "import_id": existing,
            "catalog_version": catalog.catalog_version,
            "source": source,
            "checksum": checksum,
            "advisory_count": len(catalog.advisories),
            "duplicate": True,
            "reactivated": False,
            "imported_at": imported,
        }
    if existing:
        import_id = str(existing)
    else:
        connection.execute(
            text(
                """
                INSERT INTO advisory_catalog_imports (
                    import_id, catalog_version, source, source_version,
                    source_license, provenance, checksum, generated_at,
                    imported_at, advisory_count, status
                )
                VALUES (
                    :import_id, :catalog_version, :source, :source_version,
                    :source_license, :provenance, :checksum, :generated_at,
                    :imported_at, :advisory_count, 'completed'
                )
                """
            ),
            {
                "import_id": import_id,
                "catalog_version": catalog.catalog_version,
                "source": source,
                "source_version": catalog.source.version,
                "source_license": catalog.source.license,
                "provenance": catalog.source.provenance,
                "checksum": checksum,
                "generated_at": catalog.generated_at,
                "imported_at": imported,
                "advisory_count": len(catalog.advisories),
            },
        )
    imported_advisory_ids: list[str] = []
    for record in catalog.advisories:
        advisory_id = advisory_id_for(
            source=source,
            source_record_id=record.id,
        )
        imported_advisory_ids.append(advisory_id)
        connection.execute(
            text(
                """
                INSERT INTO advisories (
                    advisory_id, source, source_record_id, source_version,
                    title, summary, severity, cvss, known_exploited,
                    published_at, modified_at, withdrawn_at, current,
                    catalog_import_id, checksum
                )
                VALUES (
                    :advisory_id, :source, :source_record_id, :source_version,
                    :title, :summary, :severity, :cvss, :known_exploited,
                    :published_at, :modified_at, :withdrawn_at, TRUE,
                    :catalog_import_id, :checksum
                )
                ON CONFLICT (advisory_id) DO UPDATE SET
                    source_version = EXCLUDED.source_version,
                    title = EXCLUDED.title,
                    summary = EXCLUDED.summary,
                    severity = EXCLUDED.severity,
                    cvss = EXCLUDED.cvss,
                    known_exploited = EXCLUDED.known_exploited,
                    published_at = EXCLUDED.published_at,
                    modified_at = EXCLUDED.modified_at,
                    withdrawn_at = EXCLUDED.withdrawn_at,
                    -- A new activation whenever the advisory was not current
                    -- or its content changed: identical content activated
                    -- again is never the activation an earlier run evaluated.
                    activation = advisories.activation + CASE
                        WHEN advisories.current = FALSE
                             OR advisories.checksum <> EXCLUDED.checksum
                            THEN 1 ELSE 0 END,
                    current = TRUE,
                    catalog_import_id = EXCLUDED.catalog_import_id,
                    checksum = EXCLUDED.checksum,
                    updated_at = NOW()
                """
            ),
            {
                "advisory_id": advisory_id,
                "source": source,
                "source_record_id": record.id,
                "source_version": catalog.source.version,
                "title": record.title,
                "summary": record.summary,
                "severity": record.severity,
                "cvss": record.cvss,
                "known_exploited": record.known_exploited,
                "published_at": record.published_at,
                "modified_at": record.modified_at,
                "withdrawn_at": record.withdrawn_at,
                "catalog_import_id": import_id,
                "checksum": _record_checksum(record),
            },
        )
        for table in (
            "advisory_aliases",
            "advisory_references",
        ):
            connection.execute(
                text(f"DELETE FROM {table} WHERE advisory_id = :advisory_id"),
                {"advisory_id": advisory_id},
            )
        connection.execute(
            text(
                """
                DELETE FROM advisory_affected_components
                WHERE advisory_id = :advisory_id
                """
            ),
            {"advisory_id": advisory_id},
        )
        for alias in record.aliases:
            connection.execute(
                text(
                    """
                    INSERT INTO advisory_aliases (advisory_id, alias)
                    VALUES (:advisory_id, :alias)
                    """
                ),
                {"advisory_id": advisory_id, "alias": alias},
            )
        for reference_ordinal, reference in enumerate(record.references):
            connection.execute(
                text(
                    """
                    INSERT INTO advisory_references (
                        advisory_id, ordinal, reference_type, reference_url
                    )
                    VALUES (
                        :advisory_id, :ordinal, :reference_type, :reference_url
                    )
                    """
                ),
                {
                    "advisory_id": advisory_id,
                    "ordinal": reference_ordinal,
                    "reference_type": reference.type,
                    "reference_url": reference.url,
                },
            )
        for affected_ordinal, affected in enumerate(record.affected):
            canonical_identifier = (
                purl_identity(affected.identifier)
                if affected.identifier
                else None
            )
            normalized_name = normalized_token(affected.name)
            identity = canonical_identifier or "\x1f".join(
                (
                    affected.vendor or "",
                    affected.namespace or "",
                    normalized_name,
                )
            )
            affected_id = affected_id_for(
                advisory_id=advisory_id,
                ecosystem=affected.ecosystem,
                identity=identity,
                ordinal=affected_ordinal,
            )
            connection.execute(
                text(
                    """
                    INSERT INTO advisory_affected_components (
                        affected_id, advisory_id, ecosystem, namespace, vendor,
                        name, normalized_name, canonical_identifier,
                        exact_versions_json, fixed_versions_json,
                        architectures_json, platforms_json
                    )
                    VALUES (
                        :affected_id, :advisory_id, :ecosystem, :namespace,
                        :vendor, :name, :normalized_name, :canonical_identifier,
                        CAST(:exact_versions_json AS JSONB),
                        CAST(:fixed_versions_json AS JSONB),
                        CAST(:architectures_json AS JSONB),
                        CAST(:platforms_json AS JSONB)
                    )
                    """
                ),
                {
                    "affected_id": affected_id,
                    "advisory_id": advisory_id,
                    "ecosystem": affected.ecosystem,
                    "namespace": affected.namespace,
                    "vendor": affected.vendor,
                    "name": affected.name,
                    "normalized_name": normalized_name,
                    "canonical_identifier": canonical_identifier,
                    "exact_versions_json": _json(affected.exact_versions),
                    "fixed_versions_json": _json(affected.fixed_versions),
                    "architectures_json": _json(affected.architectures),
                    "platforms_json": _json(affected.platforms),
                },
            )
            for range_ordinal, version_range in enumerate(affected.ranges):
                range_id = "rng_" + hashlib.sha256(
                    f"{affected_id}\x00{range_ordinal}".encode("utf-8")
                ).hexdigest()[:32]
                connection.execute(
                    text(
                        """
                        INSERT INTO advisory_version_ranges (
                            range_id, affected_id, ordinal, introduced,
                            introduced_unbounded, introduced_inclusive, fixed, fixed_inclusive,
                            last_affected, last_affected_inclusive
                        )
                        VALUES (
                            :range_id, :affected_id, :ordinal, :introduced,
                            :introduced_unbounded, :introduced_inclusive, :fixed, :fixed_inclusive,
                            :last_affected, :last_affected_inclusive
                        )
                        """
                    ),
                    {
                        "range_id": range_id,
                        "affected_id": affected_id,
                        "ordinal": range_ordinal,
                        **version_range.model_dump(),
                    },
                )
    stale_statement = text(
        """
        UPDATE advisories
        SET current = FALSE, activation = activation + 1, updated_at = NOW()
        WHERE LOWER(source) = LOWER(:source)
          AND current = TRUE
        """
        + (
            "\n          AND advisory_id NOT IN :advisory_ids"
            if imported_advisory_ids
            else ""
        )
    )
    params: dict[str, Any] = {"source": source}
    if imported_advisory_ids:
        stale_statement = stale_statement.bindparams(
            bindparam("advisory_ids", expanding=True)
        )
        params["advisory_ids"] = imported_advisory_ids
    connection.execute(stale_statement, params)
    return {
        "import_id": import_id,
        "catalog_version": catalog.catalog_version,
        "source": source,
        "checksum": checksum,
        "advisory_count": len(catalog.advisories),
        "duplicate": existing is not None,
        "reactivated": existing is not None,
        "imported_at": imported,
    }


class DirectImportRefused(ValueError):
    def __init__(self, code: str, summary: str) -> None:
        super().__init__(summary)
        self.code = code[:80]
        self.summary = summary[:240]


def refuse_unproven_direct_import(catalog: AdvisoryCatalog, *, checksum: str | None = None) -> None:
    """Allow a direct write only for content that labels itself as laboratory data.

    Operational advisory state is reached only through signed activation, so a
    direct write must carry its own laboratory marker in the content (version,
    provenance, test licence or a reviewed fixture fingerprint). It may never
    claim a registered operational source or a vendor import profile.
    """

    from .advisory_feed_registry import RegistryError, is_laboratory_source, load_reviewed_feed_registry
    from .advisory_sync_service import content_signals

    if re.search(r"\bimport profile [a-z0-9][a-z0-9-]{2,63};", catalog.source.provenance, re.IGNORECASE):
        raise DirectImportRefused(
            "eligibility-direct-vendor-import",
            "vendor imports reach advisory state only through signed activation",
        )
    try:
        registry = load_reviewed_feed_registry()
    except RegistryError as exc:
        raise DirectImportRefused("eligibility-registry-unavailable", "reviewed source registry is unavailable") from exc
    name = catalog.source.name.casefold()
    for source in registry.source_document.sources:
        if source.expected_catalog_source.casefold() == name and not is_laboratory_source(source):
            raise DirectImportRefused(
                "eligibility-direct-operational-source",
                "a reviewed operational source reaches advisory state only through signed activation",
            )
    if not content_signals(catalog, checksum=checksum or ""):
        raise DirectImportRefused(
            "eligibility-direct-unmarked-input",
            "only labelled laboratory content may be written directly; other input needs signed activation",
        )


_CATALOG_LOCK_SQL = "SELECT pg_advisory_xact_lock(hashtext('openassetwatch-advisory-catalog')::bigint)"
_SCOPE_IMPORTS_SQL = """
SELECT i.import_id, i.catalog_version, i.source, i.source_version, i.source_license,
       i.provenance, i.checksum,
       COALESCE(
           jsonb_agg(
               jsonb_build_object(
                   'source_id', f.source_id,
                   'source_class', f.preview_json->'operational_eligibility'->>'source_class',
                   'status', f.preview_json->'operational_eligibility'->>'status'
               )
           ) FILTER (WHERE f.catalog_id IS NOT NULL),
           '[]'::jsonb
       ) AS feeds
FROM advisory_catalog_imports i
LEFT JOIN advisory_feed_catalogs f
  ON f.catalog_checksum = i.checksum
 AND f.catalog_version = i.catalog_version
 AND f.activation_count > 0
WHERE i.status = 'completed'
GROUP BY i.import_id
"""
# Require the database administrator's explicit declaration AND the session
# value. Session options alone cannot grant access. RESET takes effect at
# the next visible catalog snapshot, including on an already-open connection.
LABORATORY_DECLARATION_SETTING = "openassetwatch.isolation"
LABORATORY_DECLARATION_VALUE = "isolated-laboratory"
_DECLARATION_SQL = """
SELECT current_setting('openassetwatch.isolation', true)
WHERE EXISTS (
    SELECT 1
    FROM pg_catalog.pg_db_role_setting AS settings
    JOIN pg_catalog.pg_database AS db ON db.oid = settings.setdatabase
    WHERE db.datname = current_database() AND settings.setrole = 0
      AND 'openassetwatch.isolation=isolated-laboratory' = ANY(settings.setconfig)
)
"""


def laboratory_declared(connection: Any) -> bool:
    """Whether this connection's database is explicitly declared an isolated laboratory."""

    value = connection.execute(text(_DECLARATION_SQL)).scalar_one_or_none()
    return isinstance(value, str) and value == LABORATORY_DECLARATION_VALUE


_CONTENT_MARKS: dict[str, bool] = {}
_MAX_CONTENT_MARKS = 512


@dataclass(frozen=True)
class AdvisoryEvaluationScope:
    """Which advisory imports operational evaluation may read.

    A database is a laboratory database only while it is explicitly declared
    an isolated laboratory (``laboratory_declared``) and holds no proven
    operational import: everything in it is laboratory data and is evaluated,
    so isolated demos and test databases keep working. Every other database is
    operational, a fresh empty one included: only proven operational imports
    are evaluated, and laboratory and unproven imports stay retained (never
    deleted) but drive nothing. Demo mode is never inferred from stored
    content, its absence, a caller or a feed name.
    """

    mode: Literal["laboratory-database", "operational"]
    operational_import_ids: frozenset[str]
    excluded_import_ids: frozenset[str]

    @property
    def operational(self) -> bool:
        return self.mode == "operational"


def _import_row_marked(row: Any) -> bool:
    """Laboratory labels recorded on the import row itself."""

    from .advisory_feed_registry import LABORATORY_SOURCES
    from .advisory_sync_service import _SYNTHETIC_TEXT, SYNTHETIC_VERSION_PREFIXES

    version = str(row["catalog_version"] or "").casefold()
    return bool(
        any(version.startswith(prefix) for prefix in SYNTHETIC_VERSION_PREFIXES)
        or str(row["source"] or "").casefold() in {value.casefold() for value in LABORATORY_SOURCES.values()}
        or str(row["source_license"] or "").startswith("LicenseRef-Internal-Test")
        or _SYNTHETIC_TEXT.search(str(row["provenance"] or ""))
        or _SYNTHETIC_TEXT.search(str(row["source_version"] or ""))
    )


def _content_marked(connection: Any, checksum: str) -> bool:
    """Whether the retained signed catalog behind ``checksum`` labels itself as laboratory data.

    Used only for imports activated before admissions were recorded. It reads
    the embedded reviewed fingerprints alone, so the answer is immutable per
    checksum and cached. Content that cannot be re-derived from its retained
    bytes is never proven operational.
    """

    cached = _CONTENT_MARKS.get(checksum)
    if cached is not None:
        return cached
    from .advisory_catalog import CatalogValidationError, parse_catalog_bytes
    from .advisory_sync_service import content_signals

    data = connection.execute(
        text("SELECT catalog_bytes FROM advisory_feed_catalogs WHERE catalog_checksum = :checksum LIMIT 1"),
        {"checksum": checksum},
    ).scalar_one_or_none()
    try:
        catalog, parsed = parse_catalog_bytes(bytes(data or b""))
        marked = parsed != checksum or bool(content_signals(catalog, checksum=checksum, reviewed_only=True))
    except (CatalogValidationError, TypeError, ValueError):
        marked = True
    if len(_CONTENT_MARKS) >= _MAX_CONTENT_MARKS:
        _CONTENT_MARKS.clear()
    _CONTENT_MARKS[checksum] = marked
    return marked


def advisory_evaluation_scope(connection: Any) -> AdvisoryEvaluationScope:
    """Classify every completed advisory import; see ``AdvisoryEvaluationScope``.

    An import is operational only when a signed catalog activated from a
    non-laboratory source backs it, no recorded admission says otherwise and
    its import row carries no laboratory label. The admission recorded at
    activation (which examined the content under the activation lock) is the
    durable latch: when every backing activation recorded an eligible
    operational admission, the content is not re-judged later. Imports
    activated before admissions were recorded are judged from their retained
    content against the reviewed fingerprints. Direct writes have no signed
    catalog and are never operational.
    """

    from .advisory_feed_registry import LABORATORY_SOURCES

    operational: set[str] = set()
    excluded: set[str] = set()
    for row in connection.execute(text(_SCOPE_IMPORTS_SQL)).mappings().all():
        feeds = row["feeds"] if isinstance(row["feeds"], list) else json.loads(row["feeds"] or "[]")
        proven = bool(feeds) and all(
            feed.get("source_id") not in LABORATORY_SOURCES
            and feed.get("source_class") in {None, "operational"}
            and feed.get("status") in {None, "eligible"}
            for feed in feeds
        )
        admitted = all(
            feed.get("source_class") == "operational" and feed.get("status") == "eligible" for feed in feeds
        )
        if proven and not _import_row_marked(row) and (
            admitted or not _content_marked(connection, str(row["checksum"]))
        ):
            operational.add(str(row["import_id"]))
        else:
            excluded.add(str(row["import_id"]))
    return AdvisoryEvaluationScope(
        "laboratory-database" if not operational and laboratory_declared(connection) else "operational",
        frozenset(operational),
        frozenset(excluded),
    )


def laboratory_write_refused(connection: Any) -> bool:
    """Under the catalog lock: whether laboratory content may not be written here.

    Laboratory content may enter only a declared laboratory database. The lock orders
    this check with other laboratory writes; activation does not take it, so a
    write racing the first operational activation can commit, but scope is
    recomputed on every read and excludes it from operational evaluation.
    """

    connection.execute(text(_CATALOG_LOCK_SQL))
    return advisory_evaluation_scope(connection).operational


LABORATORY_ISOLATED_CODE = "eligibility-laboratory-isolated"
LABORATORY_ISOLATED_SUMMARY = "laboratory content cannot enter a database that holds operational advisory content"


class SqlAdvisoryStore:
    def __init__(self) -> None:
        self._schema_ready = False

    def _engine(self):
        from .database import get_engine

        return get_engine()

    def ensure_schema(self) -> None:
        if self._schema_ready:
            return
        from .schema_migrations import ensure_schema_ready

        ensure_schema_ready(self._engine())
        self._schema_ready = True

    def import_catalog(
        self,
        *,
        catalog: AdvisoryCatalog,
        checksum: str,
        imported_at: datetime | None = None,
    ) -> dict[str, Any]:
        """Direct catalog write for isolated laboratory and test databases.

        It carries no signed proof, so it accepts only content labelled as
        laboratory data and refuses anything claiming a reviewed operational
        source or vendor import: those reach advisory state only through
        signed preview, approval and activation.
        """

        refuse_unproven_direct_import(catalog, checksum=checksum)
        self.ensure_schema()
        with self._engine().begin() as connection:
            if laboratory_write_refused(connection):
                raise DirectImportRefused(LABORATORY_ISOLATED_CODE, LABORATORY_ISOLATED_SUMMARY)
            return import_catalog(
                connection,
                catalog=catalog,
                checksum=checksum,
                imported_at=imported_at,
            )

    def catalog_status(self) -> dict[str, Any]:
        self.ensure_schema()
        with self._engine().begin() as connection:
            scope = advisory_evaluation_scope(connection)
            # An operational database reports only its operational imports.
            import_filter = " AND import_id IN :scope_ids" if scope.operational else ""
            advisory_filter = " WHERE catalog_import_id IN :scope_ids" if scope.operational else ""
            # An empty expansion is not valid SQL; no import is named this way.
            params = {"scope_ids": sorted(scope.operational_import_ids) or ["\x1f"]} if scope.operational else {}
            row_statement = text(
                """
                    SELECT
                        import_id, catalog_version, source, source_version,
                        source_license, provenance, checksum, generated_at,
                        imported_at, advisory_count, status
                    FROM advisory_catalog_imports
                    WHERE status = 'completed'"""
                + import_filter
                + """
                    ORDER BY imported_at DESC
                    LIMIT 1
                    """
            )
            count_statement = text(
                """
                    SELECT
                        COUNT(*) FILTER (WHERE current = TRUE) AS current_count,
                        COUNT(*) FILTER (
                            WHERE current = TRUE AND withdrawn_at IS NOT NULL
                        ) AS withdrawn_count,
                        COUNT(*) FILTER (
                            WHERE current = TRUE AND known_exploited = TRUE
                        ) AS known_exploited_count
                    FROM advisories"""
                + advisory_filter
            )
            if scope.operational:
                row_statement = row_statement.bindparams(bindparam("scope_ids", expanding=True))
                count_statement = count_statement.bindparams(bindparam("scope_ids", expanding=True))
            row = connection.execute(row_statement, params).mappings().one_or_none()
            counts = connection.execute(count_statement, params).mappings().one()
        return {
            "catalog": dict(row) if row else None,
            "current_advisory_count": int(counts["current_count"] or 0),
            "withdrawn_advisory_count": int(counts["withdrawn_count"] or 0),
            "known_exploited_advisory_count": int(
                counts["known_exploited_count"] or 0
            ),
            "runtime_network_access": False,
        }

    def list_advisories_for_matching(
        self,
        *,
        advisory_id: str | None = None,
        advisory_ids: Sequence[str] | None = None,
        ecosystems: Sequence[str] | None = None,
        catalog_import_id: str | None = None,
        revision_heads_for: Sequence[str] | None = None,
        limit: int = 20_000,
    ) -> list[dict[str, Any]]:
        """Affected entries of the selected advisories, one row per entry.

        ``revision_heads_for`` names advisories whose revision the caller
        must know even when no selected entry remains: each of them that
        has none gets one head row (its advisory columns, entry columns
        NULL). Heads and entries come from the same statement, so they
        belong to the same catalog state.

        Every row carries ``operational_scope``. In an operational database a
        laboratory or unproven advisory is outside it and yields no entries,
        only its revision head when named in ``revision_heads_for``, so
        evaluation can quarantine its existing pairs. Every row also carries
        ``laboratory_database_read``: whether it was read while the database
        was still a laboratory database.
        """

        self.ensure_schema()
        if not 1 <= limit <= MAX_ADVISORY_MATCH_ROWS:
            raise ValueError(
                "advisory matching row limit must be between 1 and 200001"
            )
        safe_limit = limit
        advisory_id_values = sorted(set(advisory_ids or ()))
        if advisory_id and advisory_id_values:
            raise ValueError("advisory_id and advisory_ids are mutually exclusive")
        if len(advisory_id_values) > 20_000:
            raise ValueError("advisory ID filter limit exceeded")
        head_values = sorted(set(revision_heads_for or ()))
        if len(head_values) > 20_000:
            raise ValueError("advisory revision head limit exceeded")
        ecosystem_values = sorted(set(ecosystems or ()))
        ecosystem_filter = (
            "\n              AND aac.ecosystem IN :ecosystems"
            if ecosystem_values
            else ""
        )
        entry_filter = (
            "\n              AND (aac.affected_id IS NOT NULL"
            " OR a.advisory_id IN :head_ids)"
            if head_values
            else "\n              AND aac.affected_id IS NOT NULL"
        )
        advisory_ids_filter = (
            "\n              AND a.advisory_id IN :advisory_ids"
            if advisory_id_values
            else ""
        )
        # In an operational database a laboratory or unproven advisory yields no
        # entries; a prior pair's advisory still yields its revision head, so the
        # run can exclude that pair from stale-match reconciliation. The
        # scope is read in the statement's own transaction.
        scope_filter = "\n              AND (:scope_all OR a.catalog_import_id IN :scope_ids)"
        statement = text(
            """
            SELECT
                a.*, (:scope_all OR a.catalog_import_id IN :scope_ids) AS operational_scope,
                :scope_all AS laboratory_database_read,
                aac.affected_id, aac.ecosystem, aac.namespace,
                aac.vendor, aac.name, aac.normalized_name,
                aac.canonical_identifier, aac.exact_versions_json,
                aac.fixed_versions_json, aac.architectures_json,
                aac.platforms_json,
                COALESCE(
                    (
                        SELECT jsonb_agg(
                            jsonb_build_object(
                                'range_id', avr.range_id,
                                'introduced', avr.introduced,
                                'introduced_unbounded', avr.introduced_unbounded,
                                'introduced_inclusive', avr.introduced_inclusive,
                                'fixed', avr.fixed,
                                'fixed_inclusive', avr.fixed_inclusive,
                                'last_affected', avr.last_affected,
                                'last_affected_inclusive',
                                    avr.last_affected_inclusive
                            )
                            ORDER BY avr.ordinal
                        )
                        FROM advisory_version_ranges avr
                        WHERE avr.affected_id = aac.affected_id
                    ),
                    '[]'::jsonb
                ) AS ranges_json,
                COALESCE(
                    (
                        SELECT jsonb_agg(aa.alias ORDER BY aa.alias)
                        FROM advisory_aliases aa
                        WHERE aa.advisory_id = a.advisory_id
                    ),
                    '[]'::jsonb
                ) AS aliases_json
            FROM advisories a
            LEFT JOIN advisory_affected_components aac
              ON aac.advisory_id = a.advisory_id"""
            + ecosystem_filter
            + scope_filter
            + """
            WHERE (:advisory_id IS NULL OR a.advisory_id = :advisory_id)
              AND (:catalog_import_id IS NULL OR a.catalog_import_id = :catalog_import_id)
            """
            + advisory_ids_filter
            + entry_filter
            + """
            ORDER BY a.advisory_id, aac.affected_id
            LIMIT :limit
            """
        )
        params: dict[str, Any] = {
            "advisory_id": advisory_id,
            "catalog_import_id": catalog_import_id,
            "limit": safe_limit,
        }
        if ecosystem_values:
            statement = statement.bindparams(
                bindparam("ecosystems", expanding=True)
            )
            params["ecosystems"] = ecosystem_values
        if advisory_id_values:
            statement = statement.bindparams(
                bindparam("advisory_ids", expanding=True)
            )
            params["advisory_ids"] = advisory_id_values
        if head_values:
            statement = statement.bindparams(bindparam("head_ids", expanding=True))
            params["head_ids"] = head_values
        statement = statement.bindparams(bindparam("scope_ids", expanding=True))
        with self._engine().begin() as connection:
            scope = advisory_evaluation_scope(connection)
            params["scope_all"] = not scope.operational
            # An empty expansion is not valid SQL; no import is named this way.
            params["scope_ids"] = sorted(scope.operational_import_ids) or ["\x1f"]
            rows = connection.execute(statement, params).mappings().all()
        items = []
        for row in rows:
            item = dict(row)
            for source, target in (
                ("exact_versions_json", "exact_versions"),
                ("fixed_versions_json", "fixed_versions"),
                ("architectures_json", "architectures"),
                ("platforms_json", "platforms"),
                ("ranges_json", "ranges"),
                ("aliases_json", "aliases"),
            ):
                item[target] = _json_value(item.pop(source), [])
            items.append(item)
        return items
