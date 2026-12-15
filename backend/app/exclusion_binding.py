"""Immutable subject binding shared by the exclusion journal and assessment projection."""
from datetime import datetime
from hashlib import sha256
import json

from . import authoritative_exclusions as rules


def target(row):
    """No fallback to component labels. A changed observation invalidates earlier review."""
    fields = ("site_id", "asset_id", "component_id", "component_source_snapshot_id",
              "component_normalized_version", "component_identity")
    if (row.get("advisory_evidence_state") != "verified" or not row.get("advisory_current")
            or row.get("withdrawn_at") or row.get("component_freshness") != "fresh"
            or row.get("component_active") is not True or row.get("match_status") != "affected"
            or not all(row.get(k) for k in (*fields, "source", "advisory_checksum"))):
        return None
    data = json.dumps([row[k] for k in fields], sort_keys=True, allow_nan=False)
    return rules.ExclusionTarget(row["match_id"], row["site_id"], row["component_id"],
        "sha256:" + sha256(data.encode()).hexdigest(), row["source"], row["advisory_id"],
        "sha256:" + row["advisory_checksum"].removeprefix("sha256:"))


def snapshot(data):
    value = dict(data)
    value["subject"] = rules.ExclusionSubject(**value["subject"])
    for key in ("occurred_at", "approved_at", "effective_from", "expires_at", "tested_at", "recorded_at"):
        if value.get(key):
            value[key] = datetime.fromisoformat(value[key])
    if "test_id" in value:
        return rules.ControlTest(**value)
    value["evidence_references"] = tuple(value["evidence_references"])
    return rules.ExclusionRevision(**value)
