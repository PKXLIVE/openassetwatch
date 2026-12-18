"""Redaction and fixed-template rendering for remediation notifications.

Templates are reviewed server code: operators choose which event types notify,
never the wording, so no operator text is ever interpreted as a template.
Untrusted text (an owner label) is reduced to a single printable line, has
contact details, links and secret-like values replaced by markers, and is
bounded before it is stored. Rendered HTML is the escaped text in one
paragraph: it carries no markup from any input and no links.
"""

from __future__ import annotations

import html
import re
import unicodedata
from typing import Any

from .remediation_notification_contracts import EVENT_TYPES, FACT_MODELS

TEMPLATE_VERSION = "oaw.remediation-notification.v1"
LABEL_MAXIMUM = 120
SUBJECT_MAXIMUM = 120

_LINK = re.compile(r"(?i)\b(?:[a-z][a-z0-9+.-]{1,15}://|www\.)\S+")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
# Consume a complete quoted value (including escaped quotes), or an unquoted
# token. For an unclosed quote, redact through end of line rather than leak
# the remaining words of a potentially sensitive value.
_SECRET_ATOM = r"(?:\"(?:\\(?:.|$)|[^\"\\])*(?:\"|$)|'(?:\\(?:.|$)|[^'\\])*(?:'|$)|\S+)"
# An explicit authorization label may contain an arbitrary authentication
# scheme, spaces, quoted parameters, and commas. Suppress the remainder of
# the normalized line; never guess which portion of a header is the secret.
_AUTH_HEADER = re.compile(
    r"(?i)(?<!\w)[\"']?(?:proxy[- ]?)?authorization\b[\"']?(?:\s*[:=]\s*|\s+)\S.*"
)
_SECRET_FIELD = re.compile(
    r"(?i)\b(?:password|passwd|pwd|secret|token|api[_ -]?key|access[_ -]?key|bearer|authorization)\b"
    r"(?:\s*[:=]\s*|\s+(?:is|was|=)\s+|\s+)" + _SECRET_ATOM
)
# Recognize a conservative range of domestic and international contact-number
# formats, including an optional extension. Numeric labels resembling telephone
# numbers are intentionally suppressed rather than disclosed.
_PHONE = re.compile(
    r"(?<!\w)(?:\+?\d|\(\d{2,4}\))(?:[ ().-]*\d){6,14}"
    r"(?:\s*(?:ext\.?|x)\s*\d{1,6})?(?!\w)", re.IGNORECASE
)
# A long run mixing letters and digits reads as a key or token, not a name.
_SECRET_VALUE = re.compile(
    r"(?<![A-Za-z0-9+/_=-])(?=[A-Za-z0-9+/_=-]*[0-9])(?=[A-Za-z0-9+/_=-]*[A-Za-z])"
    r"[A-Za-z0-9+/_=-]{24,}(?![A-Za-z0-9+/_=-])"
)
_RULES = (("secret", _AUTH_HEADER), ("secret", _SECRET_FIELD), ("link", _LINK), ("email", _EMAIL),
          ("phone", _PHONE), ("secret", _SECRET_VALUE))


def redact_text(value: str, *, maximum: int) -> tuple[str, list[str]]:
    """Return ``value`` as one bounded printable line with sensitive spans replaced, and what changed."""

    kinds: set[str] = set()
    characters: list[str] = []
    for char in value:
        category = unicodedata.category(char)
        if category == "Cf":
            kinds.add("format")  # bidirectional overrides, zero-width and other invisible characters
        elif category in ("Cc", "Zl", "Zp"):
            characters.append(" ")
        else:
            characters.append(char)
    text = " ".join("".join(characters).split())
    for kind, pattern in _RULES:
        text, count = pattern.subn(f"[redacted:{kind}]", text)
        if count:
            kinds.add(kind)
    if len(text) > maximum:
        text = text[: maximum - 1].rstrip() + "…"
        kinds.add("truncated")
    return text, sorted(kinds)


def sanitize_facts(event_type: str, facts: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Validate ``facts`` for ``event_type`` and redact its free-text fields before storage."""

    if event_type not in FACT_MODELS:
        raise ValueError("unknown remediation notification event type")
    clean = FACT_MODELS[event_type].model_validate(facts).model_dump()
    redactions: list[dict[str, Any]] = []
    label = clean.get("owner_label")
    if isinstance(label, str):
        clean["owner_label"], kinds = redact_text(label, maximum=LABEL_MAXIMUM)
        if not clean["owner_label"]:
            clean["owner_label"], kinds = "[redacted:empty]", sorted({*kinds, "empty"})
        if kinds:
            redactions.append({"field": "owner_label", "kinds": kinds})
    return clean, redactions


def sample_facts(event_type: str) -> dict[str, Any]:
    """Synthetic facts for previewing a template; never derived from stored records."""

    finding, work = "fnd_" + "0" * 32, "fwi_" + "0" * 32
    samples: dict[str, dict[str, Any]] = {
        "work_item_created": {"finding_id": finding, "work_item_id": work, "work_status": "open"},
        "work_status_changed": {"finding_id": finding, "work_item_id": work, "from_status": "open",
                                "to_status": "in_progress"},
        "work_owner_changed": {"finding_id": finding, "work_item_id": work, "owner_kind": "team",
                               "owner_label": "Example team"},
        "verification_recorded": {"finding_id": finding, "verification_state": "verified"},
    }
    if event_type not in samples:
        raise ValueError("unknown remediation notification event type")
    return dict(samples[event_type])


def _status(value: str) -> str:
    return value.replace("_", " ")


def render(event_type: str, facts: dict[str, Any], *, site_id: str) -> dict[str, str]:
    """Render stored (already redacted) facts with the fixed template for ``event_type``."""

    if event_type not in EVENT_TYPES:
        raise ValueError("unknown remediation notification event type")
    f = FACT_MODELS[event_type].model_validate(facts).model_dump()
    if event_type == "work_item_created":
        subject = "Remediation work opened"
        text = (f"Remediation work {f['work_item_id']} was opened for finding {f['finding_id']} "
                f"on site {site_id} with status {_status(f['work_status'])}.")
    elif event_type == "work_status_changed":
        subject = "Remediation work status changed"
        text = (f"Remediation work {f['work_item_id']} for finding {f['finding_id']} on site {site_id} "
                f"changed from {_status(f['from_status'])} to {_status(f['to_status'])}.")
    elif event_type == "work_owner_changed":
        subject = "Remediation work owner changed"
        if f["owner_kind"] is None:
            owner = "no owner"
        else:
            owner = f"{f['owner_kind']} \"{f['owner_label']}\" (unverified label)"
        text = (f"Remediation work {f['work_item_id']} for finding {f['finding_id']} on site {site_id} "
                f"is now assigned to {owner}.")
    else:
        subject = "Remediation verification recorded"
        text = (f"Verification for finding {f['finding_id']} on site {site_id} recorded the state "
                f"{f['verification_state']}. Deterministic verification owns this state.")
    return {
        "subject": subject[:SUBJECT_MAXIMUM],
        "text": text,
        "html": "<p>" + html.escape(text, quote=True) + "</p>",
        "template_version": TEMPLATE_VERSION,
    }
