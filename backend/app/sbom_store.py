"""Immutable declaration revisions and append-only site/asset/artifact events."""
import hashlib
from sqlalchemy import text


class SnapshotConflict(Exception):
    pass


def snapshot(site, asset, artifact, *, actor=None, payload=None, graph=None, undo=None, authorize):
    from .database import get_engine

    scope = "site_id=:site AND asset_key=:key AND artifact=:artifact"
    params = {"site": site, "asset": asset, "artifact": artifact}
    with get_engine().begin() as conn:
        def query(sql):
            return conn.execute(text(sql), params)

        # Serialize requests on the existing site-owned subject, even on initial import.
        key = query("SELECT asset_key FROM control_tower_assets WHERE site_id=:site AND asset_id=:asset "
                    "FOR UPDATE").scalar_one_or_none()
        if key is None:
            return None
        params["key"] = key
        rows = query(f"SELECT generation,digest,action FROM sbom_events WHERE {scope} "
                     "ORDER BY generation DESC LIMIT 2").mappings().all()
        generation = rows[0]["generation"] if rows else 0
        action = None
        if payload is not None:
            params.update(digest=graph.digest, payload=payload, format=graph.format,
                          document=hashlib.sha256(graph.document.encode()).hexdigest(),
                          revision=graph.revision or 0)
            if graph.site_id != site or graph.artifact_sha256 != artifact or not actor:
                raise SnapshotConflict
            if not rows or rows[0]["digest"] != graph.digest:
                # The serial identifies a document across schema upgrades and rollback.
                params["family"] = graph.format.split("-", 1)[0]
                previous = query(f"SELECT max(revision) FROM sbom_declarations WHERE {scope} "
                                 "AND split_part(format, '-', 1)=:family AND document_key=:document").scalar()
                if previous is not None and previous >= params["revision"]:
                    raise SnapshotConflict
                query("""INSERT INTO sbom_declarations(site_id,asset_key,artifact,digest,format,
                         document_key,revision,payload) VALUES
                         (:site,:key,:artifact,:digest,:format,:document,:revision,:payload)""")
                action = "import"
        elif undo is not None:
            if not actor or len(rows) != 2 or undo != generation or rows[0]["action"] == "rollback":
                raise SnapshotConflict
            params["digest"] = rows[1]["digest"]
            action = "rollback"
        elif not rows:
            return None
        else:
            params["digest"] = rows[0]["digest"]
        if action:
            generation += 1
            params.update(action=action, generation=generation, actor=actor)
            query("""INSERT INTO sbom_events(site_id,asset_key,artifact,generation,digest,action,operator_id)
                     VALUES (:site,:key,:artifact,:generation,:digest,:action,:actor)""")
        row = query(f"SELECT payload,imported_at FROM sbom_declarations WHERE {scope} "
                    "AND digest=:digest").mappings().one()
        saved = bytes(row["payload"])
        if hashlib.sha256(saved).hexdigest() != params["digest"]:
            raise SnapshotConflict
        authorize()
        return generation, saved, row["imported_at"]
