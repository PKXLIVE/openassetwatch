"""Verified external scope registry (CTEM-GAP-03, ADR-0002 AD-02).

A scope record says that an operator verified, for one site, that a domain,
hostname, public address, network, or autonomous system may be the subject of
future read-only external enrichment. The registry is local: nothing in this
module or its store performs an external call, and no provider adapter
exists yet.

Rules that keep the registry honest:

- Values are canonical and typed. Matching is exact in v1: approving a root
  domain or an ASN never authorizes a hostname, address, or network related
  to it, and approving a network never authorizes another network.
- Verification needs a documented basis (owner or customer attestation, or
  administrator review of an ownership or contractual authorization record)
  and evidence whose stated coverage includes the exact scope value. A
  certificate, DNS, registration, or routing association is not a method.
- Every approval expires. A record is expired at and after its expiry time.
- Requester and approver labels are unverified text under the shared
  administrative token. Independent approval is recorded as recommended, not
  enforced, until per-user identity exists.
- The guard denies anything it cannot positively authorize, including a
  record that disagrees with its append-only history.
"""

from __future__ import annotations

import ipaddress
import re
import string
from datetime import datetime, timedelta
from typing import Any, Iterable, Mapping

import idna

SCOPE_PRINCIPAL = "api-admin-token"

SCOPE_TYPES: tuple[str, ...] = ("root-domain", "fqdn", "public-ip", "cidr", "asn")
STATUSES: tuple[str, ...] = ("proposed", "verified", "rejected")
EFFECTIVE_STATUSES: tuple[str, ...] = ("proposed", "verified", "expired", "rejected")
# Read-only lookups from ADR-0002 AD-04. There is deliberately no active
# scanning, credential checking, or arbitrary request capability.
CAPABILITIES: tuple[str, ...] = (
    "certificate-transparency-lookup",
    "passive-dns-lookup",
    "provider-observation-lookup",
    "certificate-lookup",
    "registration-lookup",
    "relationship-lookup",
)
VERIFICATION_METHODS: tuple[str, ...] = (
    "owner-attestation",
    "customer-attestation",
    "administrator-ownership-record-review",
    "administrator-authorization-record-review",
)
RAW_PAYLOAD_RETENTION: tuple[str, ...] = ("discard", "retain")
MAX_VALIDITY = timedelta(days=366)
MAX_RETENTION_DAYS = 3650
MAX_LIST_ITEMS = 32
MAX_EVIDENCE_COVERS = 50
# Networks broader than these are refused rather than approved wholesale.
MIN_IPV4_PREFIX = 8
MIN_IPV6_PREFIX = 16

# Special-purpose space that is not globally reachable (IANA IPv4 and IPv6
# special-purpose registries), plus multicast and reserved space. A scope may
# not overlap any of it, even where a network-level classification calls the
# whole range global. Blocks with a few globally reachable exceptions (for
# example 192.0.0.0/24 and 2001::/23) are excluded whole, conservatively.
_NONPUBLIC_IPV4 = tuple(ipaddress.ip_network(value) for value in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
    "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
))
_IPV6_GLOBAL_UNICAST = ipaddress.ip_network("2000::/3")
_NONPUBLIC_IPV6 = tuple(ipaddress.ip_network(value) for value in (
    "2001::/23", "2001:db8::/32", "2002::/16", "3ffe::/16", "3fff::/20",
))
_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_PROVIDER = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_ASN = re.compile(r"^(?:AS)?([0-9]{1,10})$", re.IGNORECASE)
# Reserved, documentation, and private-use autonomous system numbers
# (RFC 6996, RFC 5398, RFC 7300, RFC 6793 AS_TRANS).
_RESERVED_ASNS = (
    (0, 0), (23456, 23456), (64496, 64511), (64512, 65534), (65535, 65535),
    (65536, 65551), (4200000000, 4294967294), (4294967295, 4294967295),
)


class ScopeValueError(ValueError):
    """A caller-safe validation failure."""


def _label(label: str) -> str:
    """One label in its A-label form, under IDNA2008 without lenient mapping.

    Only ASCII letters are case-folded. Characters that a compatibility
    mapping would change into others (sharp s, final sigma, full-width forms,
    joiners, non-ASCII capitals) are kept distinct or refused, so two
    different registrable names never collapse into one record.
    """

    label = label.translate(_ASCII_LOWER)
    try:
        if not label.isascii():
            return idna.alabel(label).decode("ascii")
        if label.startswith("xn--") and idna.alabel(idna.ulabel(label)).decode("ascii") != label:
            raise ScopeValueError("an A-label must be in its canonical form")
    except (idna.IDNAError, UnicodeError) as exc:
        raise ScopeValueError("invalid internationalized domain name") from exc
    return label


def _domain(value: str) -> str:
    text = value.strip()
    if not text or any(character in text for character in "*/:@ \t\r\n"):
        raise ScopeValueError("domain names must be plain names without wildcards, schemes, or ports")
    if text.endswith("."):
        text = text[:-1]
    text = ".".join(_label(label) for label in text.split("."))
    labels = text.split(".")
    if len(text) > 253 or len(labels) < 2 or not all(_LABEL.match(label) for label in labels):
        raise ScopeValueError("invalid domain name")
    if labels[-1].isdigit():
        raise ScopeValueError("a domain name cannot end in a numeric label")
    return text


def _contains_nonpublic(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    if network.version == 6:
        if not network.subnet_of(_IPV6_GLOBAL_UNICAST):
            return True
        return any(network.overlaps(item) for item in _NONPUBLIC_IPV6)
    return any(network.overlaps(item) for item in _NONPUBLIC_IPV4)


def _public_address(value: str) -> str:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise ScopeValueError("invalid IP address") from exc
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        raise ScopeValueError("use the IPv4 form of an IPv4-mapped address")
    if not address.is_global or address.is_multicast or _contains_nonpublic(ipaddress.ip_network(address)):
        raise ScopeValueError("only public, globally routable addresses can be registered")
    return str(address)


def _public_network(value: str) -> str:
    text = value.strip()
    if "/" not in text:
        raise ScopeValueError("a network needs a prefix length")
    try:
        network = ipaddress.ip_network(text, strict=True)
    except ValueError as exc:
        raise ScopeValueError("invalid network; host bits must be zero") from exc
    minimum = MIN_IPV4_PREFIX if network.version == 4 else MIN_IPV6_PREFIX
    if network.prefixlen < minimum:
        raise ScopeValueError(f"networks broader than /{minimum} cannot be registered")
    if not network.is_global or network.is_multicast:
        raise ScopeValueError("only public, globally routable networks can be registered")
    if _contains_nonpublic(network):
        raise ScopeValueError("the network contains private, shared, documentation, or other non-public space")
    return str(network)


def _asn(value: str) -> str:
    match = _ASN.match(value.strip())
    if match is None:
        raise ScopeValueError("invalid autonomous system number")
    number = int(match.group(1))
    if number > 4294967295 or any(low <= number <= high for low, high in _RESERVED_ASNS):
        raise ScopeValueError("reserved, private, or documentation autonomous system numbers cannot be registered")
    return f"AS{number}"


_NORMALIZERS = {
    "root-domain": _domain,
    "fqdn": _domain,
    "public-ip": _public_address,
    "cidr": _public_network,
    "asn": _asn,
}


def normalize_scope(scope_type: str, value: str) -> str:
    """The canonical form of a typed scope value."""

    normalizer = _NORMALIZERS.get(scope_type)
    if normalizer is None:
        raise ScopeValueError("unsupported scope type")
    if not isinstance(value, str) or len(value) > 300:
        raise ScopeValueError("invalid scope value")
    return normalizer(value)


def normalize_capabilities(values: Iterable[str]) -> list[str]:
    items = sorted(set(values))
    if not items:
        raise ScopeValueError("at least one capability is required")
    unknown = [item for item in items if item not in CAPABILITIES]
    if unknown:
        raise ScopeValueError("unsupported capability")
    return items


def validate_provider(value: str) -> str:
    text = value.strip().lower() if isinstance(value, str) else ""
    if not _PROVIDER.match(text):
        raise ScopeValueError("invalid provider identifier")
    return text


def normalize_providers(values: Iterable[str]) -> list[str]:
    items = sorted({validate_provider(value) for value in values})
    if len(items) > MAX_LIST_ITEMS:
        raise ScopeValueError("too many blocked providers")
    return items


def normalize_evidence_covers(scope_type: str, scope_value: str, values: Iterable[str]) -> list[str]:
    """Canonical coverage of the evidence, which must include the exact scope."""

    items = sorted({normalize_scope(scope_type, value) for value in values})
    if len(items) > MAX_EVIDENCE_COVERS:
        raise ScopeValueError("too many evidence coverage entries")
    if scope_value not in items:
        raise ScopeValueError("the evidence does not cover the requested scope")
    return items


def _aware(value: datetime, name: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ScopeValueError(f"{name} must include a timezone")
    return value


def validate_expiry(expires_at: datetime, *, approved_at: datetime) -> datetime:
    expires_at = _aware(expires_at, "expires_at")
    if expires_at <= approved_at:
        raise ScopeValueError("expires_at must be after the approval time")
    if expires_at - approved_at > MAX_VALIDITY:
        raise ScopeValueError(f"approval cannot be valid for more than {MAX_VALIDITY.days} days")
    return expires_at


def effective_status(row: Mapping[str, Any], at: datetime) -> str:
    """Recorded status, with a verified record reported as expired at and after its expiry."""

    if row["status"] == "verified" and row.get("expires_at") is not None and _aware(at, "at") >= row["expires_at"]:
        return "expired"
    return str(row["status"])


# Fields the latest event must have written exactly as the current record holds them.
RECORD_FIELDS: tuple[str, ...] = (
    "scope_id", "site_id", "revision", "status", "scope_type", "scope_value", "allowed_capabilities",
    "blocked_providers", "retention_days", "raw_payload_retention", "verification_method", "evidence_reference",
    "evidence_covers", "approved_at", "expires_at", "reason", "principal", "actor_verification",
    "requester_label", "approver_label",
)


def record_agrees(row: Mapping[str, Any], latest_event: Mapping[str, Any] | None) -> bool:
    """True when the current record is exactly what its latest event wrote."""

    if latest_event is None:
        return False
    if any(row.get(field) != latest_event.get(field) for field in RECORD_FIELDS):
        return False
    if latest_event.get("occurred_at") != row.get("updated_at"):
        return False
    # The actor who wrote the revision: the approver of a verification or
    # renewal, the requester of a proposal. A rejection's actor is its own.
    if row["status"] == "verified":
        return latest_event.get("actor_label") == row.get("approver_label")
    if row["status"] == "proposed":
        return latest_event.get("actor_label") == row.get("requester_label")
    return bool(latest_event.get("actor_label"))


def _decision(allowed: bool, code: str, row: Mapping[str, Any] | None) -> dict[str, Any]:
    return {
        "allowed": allowed,
        "reason_code": code,
        "scope_id": row["scope_id"] if row is not None else None,
        "revision": int(row["revision"]) if row is not None else None,
    }


def evaluate_guard(
    row: Mapping[str, Any] | None,
    latest_event: Mapping[str, Any] | None,
    *,
    capability: str,
    provider: str,
    at: datetime,
) -> dict[str, Any]:
    """Whether one provider operation may run against one exact scope record.

    `row` is the record for the operation's site and canonical scope, or None.
    Every check must pass; the first failure is the reason.
    """

    at = _aware(at, "at")
    if capability not in CAPABILITIES:
        return _decision(False, "CAPABILITY_UNKNOWN", row)
    try:
        provider_id = validate_provider(provider)
    except ScopeValueError:
        return _decision(False, "PROVIDER_INVALID", row)
    if row is None:
        return _decision(False, "SCOPE_NOT_REGISTERED", None)
    if not record_agrees(row, latest_event):
        return _decision(False, "SCOPE_RECORD_INCONSISTENT", row)
    if row["status"] == "rejected":
        return _decision(False, "SCOPE_REJECTED", row)
    if row["status"] != "verified":
        return _decision(False, "SCOPE_NOT_VERIFIED", row)
    if at < row["approved_at"]:
        return _decision(False, "SCOPE_NOT_YET_APPROVED", row)
    if effective_status(row, at) == "expired":
        return _decision(False, "SCOPE_EXPIRED", row)
    if capability not in row["allowed_capabilities"]:
        return _decision(False, "CAPABILITY_NOT_ALLOWED", row)
    if provider_id in row["blocked_providers"]:
        return _decision(False, "PROVIDER_BLOCKED", row)
    return _decision(True, "SCOPE_AUTHORIZED", row)


GUARD_REASON_CODES: tuple[str, ...] = (
    "SCOPE_AUTHORIZED",
    "SCOPE_NOT_REGISTERED",
    "SCOPE_RECORD_INCONSISTENT",
    "SCOPE_NOT_VERIFIED",
    "SCOPE_REJECTED",
    "SCOPE_NOT_YET_APPROVED",
    "SCOPE_EXPIRED",
    "CAPABILITY_UNKNOWN",
    "CAPABILITY_NOT_ALLOWED",
    "PROVIDER_INVALID",
    "PROVIDER_BLOCKED",
    "SCOPE_INVALID",
)
