"""Web page monitoring from recorded captures (attack surface, EXPERIMENTAL).

A watch names one page URL of one site whose host is a verified external
scope value. A capture is imported metadata about one fetch of that page:
status, content type, a digest of the body, the scripts the page loads, and
optionally a digest of a screenshot. Nothing here fetches, renders, or
executes anything, and no page body, text, query value, or image is stored.

Rules that keep the result honest:

- Watch URLs are canonical: http or https, an exact domain name, no
  credentials, no query. Script and redirect URLs keep no query or fragment.
- The first usable capture is the baseline. A later capture with a different
  content hash is a change; an identical hash is unchanged. Failed fetches and
  redirects that leave the watched scheme, host, and port are kept as history
  but never compared, and they keep no content.
- A script host is ``same-host`` only when it is exactly the page host.
  Every other host is ``unattributed``: no registrable-domain, shared edge, or
  origin inference is made, so a script host is never presumed to be the
  organization's or anyone else's.
- A new unattributed script host is a high change. A page that changes on
  every check is marked dynamic and its changes are muted, except high ones.
- A capture is never evidence of reachability or exposure, and decisions do
  not read the result.
- History that disagrees with its audit chain concludes nothing.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from .external_scope import ScopeValueError, normalize_scope, validate_provider

DERIVATION_VERSION = "oaw.web-monitoring.derivation.v1"
GENESIS_DIGEST = "0" * 64
DYNAMIC_AFTER = 3
MAX_URL_LENGTH = 2048
# Script and redirect references are shorter, so the largest view stays within the bridge reply limit.
MAX_REFERENCE_LENGTH = 512
MAX_SCRIPTS = 200
MAX_DIFF_ITEMS = 25
MAX_VIEW_CAPTURES = 100
MAX_VIEW_CHANGES = 50
MAX_BODY_BYTES = 10_000_000_000
MAX_CAPTURES_PER_WATCH = 1000
MAX_WATCHES_PER_SITE = 200

OUTCOMES: tuple[str, ...] = ("captured", "no-content", "fetch-failed", "redirected-off-subject")
KINDS: tuple[str, ...] = ("html", "script", "other")
SEVERITIES: tuple[str, ...] = ("info", "low", "medium", "high")
WATCH_STATES: tuple[str, ...] = (
    "no-captures", "baseline", "unchanged", "changed", "no-content", "fetch-failed", "redirected-off-subject",
    "unknown",
)
EVENT_TYPES: tuple[str, ...] = ("created", "paused", "resumed", "capture-recorded", "capture-withdrawn")
REASON_CODES: tuple[str, ...] = (
    "WEB_NO_CAPTURES",
    "WEB_BASELINE_RECORDED",
    "WEB_CONTENT_UNCHANGED",
    "WEB_CONTENT_CHANGED",
    "WEB_NO_CONTENT",
    "WEB_FETCH_FAILED",
    "WEB_REDIRECTED_OFF_SUBJECT",
    "WEB_CHANGES_MUTED_DYNAMIC",
    "WEB_HISTORY_INCONSISTENT",
    "WEB_SCOPE_NOT_CURRENT",
)
LIMITATION_CODES: tuple[str, ...] = ("REACHABILITY_NOT_INFERRED", "SCRIPT_HOST_OWNERSHIP_NOT_INFERRED")

_STATE_REASON = {
    "baseline": "WEB_BASELINE_RECORDED",
    "unchanged": "WEB_CONTENT_UNCHANGED",
    "changed": "WEB_CONTENT_CHANGED",
    "no-content": "WEB_NO_CONTENT",
    "fetch-failed": "WEB_FETCH_FAILED",
    "redirected-off-subject": "WEB_REDIRECTED_OFF_SUBJECT",
}
_DEFAULT_PORTS = {"http": 80, "https": 443}
_PATH = re.compile(r"^/(?:[A-Za-z0-9\-._~!$&'()*+,;=:@/]|%[0-9A-Fa-f]{2})*$")
_PRINTABLE = re.compile(r"^[\x20-\x7e]+$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_RECORD_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_CAPTURE_KEYS = frozenset({
    "source", "source_record_id", "captured_at", "status_code", "content_type", "final_url", "body_sha256",
    "body_bytes", "truncated", "scripts", "screenshot_sha256",
})
_REQUIRED_KEYS = frozenset({"source", "source_record_id", "captured_at", "status_code"})


class WebMonitoringValueError(ValueError):
    """A caller-safe validation failure."""


def _aware(value: Any, name: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise WebMonitoringValueError(f"{name} must include a timezone")
    return value


_DOT_SEGMENTS = frozenset({".", ".."})
_ESCAPE = re.compile(r"%([0-9A-Fa-f]{2})")
_UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def _one_spelling(path: str) -> str:
    """Decode escaped unreserved characters and uppercase every other escape."""

    def fold(found: re.Match) -> str:
        character = chr(int(found.group(1), 16))
        return character if character in _UNRESERVED else "%" + found.group(1).upper()

    return _ESCAPE.sub(fold, path)


def _parts(value: Any, *, reference: bool):
    limit = MAX_REFERENCE_LENGTH if reference else MAX_URL_LENGTH
    if not isinstance(value, str) or not value or len(value) > limit or not _PRINTABLE.fullmatch(value):
        raise WebMonitoringValueError("invalid URL")
    if " " in value or "\\" in value:
        raise WebMonitoringValueError("invalid URL")
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError as exc:
        raise WebMonitoringValueError("invalid URL") from exc
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS or not parts.netloc:
        raise WebMonitoringValueError("only absolute http and https URLs are accepted")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise WebMonitoringValueError("URLs cannot carry credentials")
    if port is not None and not 1 <= port <= 65535:
        raise WebMonitoringValueError("invalid port")
    path = parts.path or "/"
    if not _PATH.fullmatch(path):
        raise WebMonitoringValueError("invalid URL path")
    path = _one_spelling(path)
    segments = path.split("/")
    # Dot segments would let one page have many spellings; they are refused, never resolved.
    if any(segment in _DOT_SEGMENTS for segment in segments):
        raise WebMonitoringValueError("URL paths cannot carry dot segments")
    has_query = "?" in value.split("#", 1)[0]
    has_parameters = ";" in path
    if (has_query or has_parameters) and not reference:
        raise WebMonitoringValueError("a watched URL cannot carry a query or path parameters")
    if has_parameters:
        # Path parameters are dropped like a query: they can carry session values.
        path = "/".join(segment.split(";", 1)[0] for segment in segments)
    effective = port if port is not None else _DEFAULT_PORTS[scheme]
    return scheme, parts.hostname or "", effective, path, has_query or has_parameters


def _origin(scheme: str, host: str, port: int) -> str:
    shown = host if ":" not in host else f"[{host}]"
    suffix = "" if _DEFAULT_PORTS[scheme] == port else f":{port}"
    return f"{scheme}://{shown}{suffix}"


def normalize_watch_url(value: Any) -> dict[str, Any]:
    """The canonical form of a watched page URL; its host must be an exact domain name."""

    scheme, host, port, path, _ = _parts(value, reference=False)
    try:
        host = normalize_scope("fqdn", host)
    except ScopeValueError as exc:
        raise WebMonitoringValueError("a watched URL needs a domain name host") from exc
    return {"url": _origin(scheme, host, port) + path, "scheme": scheme, "host": host, "port": port,
            "service_key": f"tcp/{port}"}


def _reference(value: Any) -> dict[str, Any]:
    """A script or redirect URL with its query, path parameters and fragment removed."""

    scheme, host, port, path, has_query = _parts(value, reference=True)
    try:
        host = normalize_scope("fqdn", host)
    except ScopeValueError:
        try:
            address = ipaddress.ip_address(host)
        except ValueError as exc:
            raise WebMonitoringValueError("invalid URL host") from exc
        if not address.is_global or address.is_multicast:
            raise WebMonitoringValueError("URL hosts must be public")
        host = str(address)
    return {"url": _origin(scheme, host, port) + path, "scheme": scheme, "host": host, "port": port,
            "query_removed": has_query}


def _hex64(value: Any, name: str, *, optional: bool) -> str | None:
    if value is None and optional:
        return None
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise WebMonitoringValueError(f"{name} must be a lowercase SHA-256 hex digest")
    return value


def _kind(content_type: str | None, path: str) -> str:
    text = (content_type or "").lower()
    if "javascript" in text or "ecmascript" in text:
        return "script"
    if "html" in text:
        return "html"
    lowered = path.lower()
    if lowered.endswith(".js") or lowered.endswith(".mjs"):
        return "script"
    if not text and (lowered.endswith("/") or lowered.endswith(".html") or lowered.endswith(".htm")):
        return "html"
    return "other"


def _scripts(values: Any, page_host: str) -> list[dict[str, Any]]:
    if not isinstance(values, list):
        raise WebMonitoringValueError("scripts must be a list")
    if len(values) > MAX_SCRIPTS:
        raise WebMonitoringValueError(f"at most {MAX_SCRIPTS} scripts are recorded")
    merged: dict[str, dict[str, Any]] = {}
    for item in values:
        if not isinstance(item, dict):
            raise WebMonitoringValueError("invalid script entry")
        keys = set(item)
        if keys == {"inline_sha256"}:
            digest = _hex64(item["inline_sha256"], "inline_sha256", optional=False)
            entry = {"identity": "inline:" + digest, "src": None, "host": None, "inline": True, "sha256": digest,
                     "host_class": None, "query_removed": False}
        elif keys in ({"src"}, {"src", "sha256"}):
            ref = _reference(item["src"])
            entry = {"identity": ref["url"], "src": ref["url"], "host": ref["host"], "inline": False,
                     "sha256": _hex64(item.get("sha256"), "sha256", optional=True),
                     "host_class": "same-host" if ref["host"] == page_host else "unattributed",
                     "query_removed": ref["query_removed"]}
        else:
            raise WebMonitoringValueError("a script is either an external src or an inline digest")
        earlier = merged.get(entry["identity"])
        if earlier is not None:
            # One identity loaded twice: a disagreeing digest is unknown, and a removed query is remembered.
            entry["sha256"] = earlier["sha256"] if earlier["sha256"] == entry["sha256"] else None
            entry["query_removed"] = earlier["query_removed"] or entry["query_removed"]
        merged[entry["identity"]] = entry
    return [merged[key] for key in sorted(merged)]


def _canonical(value: Any) -> Any:
    if isinstance(value, datetime):
        return _aware(value, "timestamp").astimezone(timezone.utc).isoformat(timespec="microseconds")
    if isinstance(value, dict):
        return {key: _canonical(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_canonical(item) for item in value]
    return value


def _sha(payload: Any) -> str:
    text = json.dumps(_canonical(payload), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def normalize_capture(watch: Mapping[str, Any], raw: Mapping[str, Any]) -> dict[str, Any]:
    """Validate one imported capture for ``watch`` and keep only its metadata."""

    if not isinstance(raw, Mapping):
        raise WebMonitoringValueError("invalid capture")
    keys = set(raw)
    if keys - _CAPTURE_KEYS:
        raise WebMonitoringValueError("unsupported capture field")
    if _REQUIRED_KEYS - keys:
        raise WebMonitoringValueError("missing capture field")
    try:
        source = validate_provider(raw["source"]) if raw["source"] == str(raw["source"]).strip().lower() else ""
    except ScopeValueError:
        source = ""
    if not source or source != watch["source"]:
        raise WebMonitoringValueError("the capture source must be the watch's source")
    record_id = raw["source_record_id"]
    if not isinstance(record_id, str) or not _RECORD_ID.fullmatch(record_id):
        raise WebMonitoringValueError("invalid source_record_id")
    captured_at = _aware(raw["captured_at"], "captured_at")
    status = raw["status_code"]
    if isinstance(status, bool) or not isinstance(status, int) or not 0 <= status <= 599:
        raise WebMonitoringValueError("status_code must be an integer from 0 to 599")
    content_type = raw.get("content_type")
    if content_type is not None and (not isinstance(content_type, str) or len(content_type) > 200
                                     or not _PRINTABLE.fullmatch(content_type)):
        raise WebMonitoringValueError("invalid content_type")
    body_bytes = raw.get("body_bytes")
    if body_bytes is not None and (isinstance(body_bytes, bool) or not isinstance(body_bytes, int)
                                   or not 0 <= body_bytes <= MAX_BODY_BYTES):
        raise WebMonitoringValueError("invalid body_bytes")
    truncated = raw.get("truncated", False)
    if not isinstance(truncated, bool):
        raise WebMonitoringValueError("truncated must be a boolean")
    body = _hex64(raw.get("body_sha256"), "body_sha256", optional=True)
    screenshot = _hex64(raw.get("screenshot_sha256"), "screenshot_sha256", optional=True)
    final = _reference(raw["final_url"]) if raw.get("final_url") is not None else None
    path = urlsplit(watch["url"]).path
    scheme = urlsplit(watch["url"]).scheme
    scripts = _scripts(raw.get("scripts", []), watch["host"])

    if status == 0 or status >= 400:
        outcome = "fetch-failed"
    elif final is not None and (final["scheme"], final["host"], final["port"]) != (scheme, watch["host"],
                                                                                    watch["port"]):
        outcome = "redirected-off-subject"
    elif status < 200 or status >= 300 or status in (204, 205):
        # Informational, empty and redirect replies are not the page's content and are never compared.
        outcome = "no-content"
    else:
        outcome = "captured"
    if outcome == "captured":
        if body is None:
            raise WebMonitoringValueError("a usable capture needs body_sha256")
        kind = _kind(content_type, final["url"] if final is not None else path)
        if kind != "html" and scripts:
            raise WebMonitoringValueError("scripts are recorded only for HTML pages")
        content_hash = _sha({"kind": kind, "status_code": status, "body_sha256": body,
                             "scripts": [f"{item['identity']} {item['sha256'] or '-'}" for item in scripts]})
    else:
        # Content that is not the watched page's own is not kept.
        kind, content_type, body, body_bytes, truncated, scripts, screenshot, content_hash = (
            None, None, None, None, False, [], None, None)
    result = {
        "source": source, "source_record_id": record_id, "captured_at": captured_at, "outcome": outcome,
        "kind": kind, "status_code": status, "content_type": content_type,
        "final_url": final["url"] if final is not None else None, "body_sha256": body, "body_bytes": body_bytes,
        "truncated": truncated, "scripts": scripts, "screenshot_sha256": screenshot, "content_hash": content_hash,
    }
    result["request_sha256"] = _sha(result)
    return result


# ------------------------------------------------------------------ derivation


def _unattributed(item: Mapping[str, Any]) -> set[str]:
    return {script["host"] for script in item["scripts"] if script["host_class"] == "unattributed"}


def _capped(values: Iterable[str]) -> tuple[list[str], bool]:
    items = sorted(values)
    return items[:MAX_DIFF_ITEMS], len(items) > MAX_DIFF_ITEMS


def _compare(prev: Mapping[str, Any], nxt: Mapping[str, Any]) -> tuple[dict[str, Any], str]:
    before = {item["identity"]: item for item in prev["scripts"]}
    after = {item["identity"]: item for item in nxt["scripts"]}
    old_hosts, new_hosts = _unattributed(prev), _unattributed(nxt)
    severity = "info"
    ranks = {name: rank for rank, name in enumerate(SEVERITIES)}

    def raise_to(level: str) -> None:
        nonlocal severity
        if ranks[level] > ranks[severity]:
            severity = level

    for identity in set(after) - set(before):
        script = after[identity]
        if script["host_class"] == "unattributed":
            raise_to("high" if script["host"] not in old_hosts else "medium")
        else:
            raise_to("low")
    changed = {identity for identity in set(after) & set(before)
               if after[identity]["sha256"] != before[identity]["sha256"]}
    if changed:
        raise_to("low")
    if nxt["kind"] == "script" and prev["body_sha256"] != nxt["body_sha256"]:
        raise_to("low")
    added, cut_a = _capped(set(after) - set(before))
    removed, cut_r = _capped(set(before) - set(after))
    altered, cut_c = _capped(changed)
    # A new or gone host always has an added or removed script on it, so these lists are never the only ones cut.
    new_list, _ = _capped(new_hosts - old_hosts)
    gone_list, _ = _capped(old_hosts - new_hosts)
    body_differs = prev["body_sha256"] != nxt["body_sha256"]
    diff = {
        "scripts_added": added, "scripts_removed": removed, "scripts_changed": altered,
        "new_unattributed_hosts": new_list, "gone_unattributed_hosts": gone_list,
        "status_from": prev["status_code"], "status_to": nxt["status_code"],
        "bytes_from": prev["body_bytes"], "bytes_to": nxt["body_bytes"],
        "body_sha256_from": prev["body_sha256"] if body_differs else None,
        "body_sha256_to": nxt["body_sha256"] if body_differs else None,
        "screenshot_changed": prev["screenshot_sha256"] != nxt["screenshot_sha256"],
        "truncated": cut_a or cut_r or cut_c,
    }
    return diff, severity


def _result(state: str, reasons: list[str], as_of: datetime, **values: Any) -> dict[str, Any]:
    base = {
        "derivation_version": DERIVATION_VERSION, "as_of": as_of, "watch_state": state, "reason_codes": reasons,
        "limitations": list(LIMITATION_CODES), "latest_capture_id": None, "baseline_capture_id": None,
        "content_hash": None, "unattributed_script_hosts": [], "latest_scripts": [], "dynamic": False,
        "captures": [], "changes": [], "capture_count": 0, "change_count": 0, "history_truncated": False,
        "withheld_captures": 0, "exposure_inference": "none", "ownership_inference": "none",
        "decision_input": "not-used",
    }
    base.update(values)
    return base


def derive_watch(
    captures: list[Mapping[str, Any]],
    withdrawals: list[Mapping[str, Any]],
    *,
    as_of: datetime,
    history_consistent: bool,
    scope_current: bool,
    withheld: int,
) -> dict[str, Any]:
    """The page's history as known before ``as_of``.

    ``captures`` are the disclosed captures of one watch, marked with
    ``integrity_state``; ``withdrawals`` are their withdrawal events.
    ``scope_current`` is whether the watch's scope authorizes disclosure now;
    when it does not, nothing is disclosed and ``withheld`` is reported.
    """

    as_of = _aware(as_of, "as_of")
    if not scope_current:
        return _result("unknown", ["WEB_SCOPE_NOT_CURRENT"], as_of, withheld_captures=withheld)
    known = sorted((item for item in captures if item["recorded_at"] < as_of),
                   key=lambda item: (item["captured_at"], item["recorded_at"], item["capture_id"]))
    known_ids = {item["capture_id"] for item in known}
    pulled = {item["capture_id"]: item for item in withdrawals
              if item["occurred_at"] < as_of and item["capture_id"] in known_ids}
    trusted = history_consistent and all(item.get("integrity_state") == "consistent" for item in known)
    if not trusted:
        # An untrusted history discloses nothing: its rows may claim any scope or content.
        return _result("unknown", ["WEB_HISTORY_INCONSISTENT"], as_of, withheld_captures=withheld + len(known))

    listed, changes = [], []
    previous: Mapping[str, Any] | None = None
    baseline_id, streak, dynamic = None, 0, False
    last: dict[str, Any] | None = None
    for item in known:
        withdrawal = pulled.get(item["capture_id"])
        entry = {**dict(item), "state_at_cutoff": "withdrawn" if withdrawal else "active",
                 "withdrawn_at": withdrawal["occurred_at"] if withdrawal else None, "comparison": "not-compared"}
        listed.append(entry)
        if withdrawal is not None:
            continue
        last = entry
        if item["outcome"] != "captured":
            continue
        if previous is None:
            entry["comparison"], baseline_id = "baseline", item["capture_id"]
        elif previous["content_hash"] == item["content_hash"]:
            entry["comparison"], streak = "unchanged", 0
        else:
            entry["comparison"] = "changed"
            streak += 1
            dynamic = dynamic or streak >= DYNAMIC_AFTER
            diff, severity = _compare(previous, item)
            changes.append({"capture_id": item["capture_id"], "from_capture_id": previous["capture_id"],
                            "detected_at": item["captured_at"], "severity": severity,
                            "muted": dynamic and severity != "high", "diff": diff})
        previous = item

    # The view lists recent history only; script lists are kept for the latest usable capture.
    history = {"captures": [_summary(item) for item in listed[-MAX_VIEW_CAPTURES:]],
               "changes": changes[-MAX_VIEW_CHANGES:], "capture_count": len(listed), "change_count": len(changes),
               "history_truncated": len(listed) > MAX_VIEW_CAPTURES or len(changes) > MAX_VIEW_CHANGES}
    if last is None:
        return _result("no-captures", ["WEB_NO_CAPTURES"], as_of, withheld_captures=withheld, **history)
    state = last["comparison"] if last["outcome"] == "captured" else last["outcome"]
    reasons = [_STATE_REASON[state]] + (["WEB_CHANGES_MUTED_DYNAMIC"] if dynamic else [])
    return _result(
        state, reasons, as_of, latest_capture_id=last["capture_id"], baseline_capture_id=baseline_id,
        content_hash=previous["content_hash"] if previous is not None else None,
        unattributed_script_hosts=sorted(_unattributed(previous)) if previous is not None else [],
        latest_scripts=list(previous["scripts"]) if previous is not None else [],
        dynamic=dynamic, withheld_captures=withheld, **history,
    )


def _summary(entry: Mapping[str, Any]) -> dict[str, Any]:
    summary = {key: value for key, value in entry.items() if key != "scripts"}
    summary["script_count"] = len(entry["scripts"])
    return summary


# ------------------------------------------------------------------ integrity

CAPTURE_DIGEST_FIELDS: tuple[str, ...] = (
    "capture_id", "watch_id", "site_id", "source", "source_record_id", "request_sha256", "captured_at",
    "recorded_at", "recorded_by", "outcome", "kind", "status_code", "content_type", "final_url", "body_sha256",
    "body_bytes", "truncated", "scripts", "screenshot_sha256", "content_hash", "scope_id", "scope_revision",
)
# The creator and creation time are checked against the created event instead.
WATCH_DIGEST_FIELDS: tuple[str, ...] = ("watch_id", "site_id", "url", "scheme", "host", "port", "source", "asset_id",
                                        "enabled")
EVENT_DIGEST_FIELDS: tuple[str, ...] = (
    "watch_id", "site_id", "revision", "event_type", "capture_id", "subject_digest", "actor_id", "reason",
    "occurred_at", "previous_digest",
)


def capture_digest(record: Mapping[str, Any]) -> str:
    """SHA-256 of every stored field of a capture."""

    return _sha({field: record[field] for field in CAPTURE_DIGEST_FIELDS})


def watch_state_digest(watch: Mapping[str, Any]) -> str:
    """SHA-256 of a watch's identity and enabled state, as one event wrote it."""

    return _sha({field: watch[field] for field in WATCH_DIGEST_FIELDS})


def event_digest(event: Mapping[str, Any]) -> str:
    """SHA-256 of an event's fields chained to the previous event's digest."""

    return _sha({field: (int(event[field]) if field == "revision" else event[field])
                 for field in EVENT_DIGEST_FIELDS})


def _history_agrees(watch: Mapping[str, Any] | None, captures: list[Mapping[str, Any]],
                    events: list[Mapping[str, Any]]) -> bool:
    if watch is None:
        return not captures and not events
    revision = int(watch["revision"])
    if revision < 1 or revision != len(events):
        return False
    ordered = sorted(events, key=lambda item: int(item["revision"]))
    if any(int(item["revision"]) != position for position, item in enumerate(ordered, start=1)):
        return False
    identity = (watch["watch_id"], watch["site_id"])
    if any((row["watch_id"], row["site_id"]) != identity for row in [*captures, *ordered]):
        return False
    if any(row["source"] != watch["source"] for row in captures):
        return False
    previous = GENESIS_DIGEST
    for item in ordered:
        if item["event_type"] not in EVENT_TYPES or item["previous_digest"] != previous:
            return False
        if item["event_digest"] != event_digest(item):
            return False
        previous = item["event_digest"]
    if any(later["occurred_at"] < earlier["occurred_at"] for earlier, later in zip(ordered, ordered[1:])):
        return False
    if ordered[0]["event_type"] != "created" or any(item["event_type"] == "created" for item in ordered[1:]):
        return False
    if ordered[0]["actor_id"] != watch["created_by"] or ordered[0]["occurred_at"] != watch["created_at"]:
        return False
    by_id = {item["capture_id"]: item for item in captures}
    if len(by_id) != len(captures):
        return False
    recorded: dict[str, Mapping[str, Any]] = {}
    withdrawn: set[str] = set()
    enabled = True
    for item in ordered:
        kind = item["event_type"]
        if kind in {"created", "paused", "resumed"}:
            if (kind == "paused" and not enabled) or (kind == "resumed" and enabled):
                return False
            enabled = kind != "paused"
            if item["capture_id"] is not None or item["subject_digest"] != watch_state_digest(
                    {**dict(watch), "enabled": enabled}):
                return False
            continue
        record = by_id.get(item["capture_id"])
        if record is None or item["subject_digest"] != capture_digest(record):
            return False
        if kind == "capture-recorded":
            if item["capture_id"] in recorded or item["occurred_at"] != record["recorded_at"] \
                    or item["actor_id"] != record["recorded_by"]:
                return False
            recorded[item["capture_id"]] = item
        else:
            if item["capture_id"] not in recorded or item["capture_id"] in withdrawn:
                return False
            withdrawn.add(item["capture_id"])
    return enabled == bool(watch["enabled"]) and set(recorded) == set(by_id)


def check_history(watch: Mapping[str, Any] | None, captures: list[Mapping[str, Any]],
                  events: list[Mapping[str, Any]]) -> tuple[bool, list[dict[str, Any]]]:
    """Mark every capture consistent only when the watch's whole history agrees.

    The history agrees when its events are numbered 1..revision, chained by
    digest from the genesis digest, never go back in time, start with exactly
    one ``created``, alternate pauses and resumes from the enabled state they
    record, record each capture exactly once by its recorder at its recording
    time with the digest of every stored field, withdraw a capture at most
    once and only after recording it, and end in the watch's current state.
    The chain is unkeyed: it detects edits, not a writer who rewrites every
    digest.
    """

    ok = _history_agrees(watch, captures, events)
    state = "consistent" if ok else "inconsistent"
    return ok, [{**dict(item), "integrity_state": state} for item in captures]
