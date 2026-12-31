"""Deterministic masking of AI Advisor model input (EXPERIMENTAL).

Status: EXPERIMENTAL. This module is used by the masking preview only. It is
not applied to Advisor runs yet, so it changes nothing a provider receives.

Before AI Advisor input could leave the platform, identifying values are
replaced with typed placeholders: host names, IP addresses and networks,
hardware (MAC) addresses, e-mail addresses, user names, asset identifiers,
site names and operator-supplied terms. Secrets are always removed. The rules
are deterministic and pattern based; no model takes part in masking.

Properties:

* The same value gets the same placeholder everywhere in one input (question,
  fields, dictionary keys and server-issued evidence identifiers), so
  evidence references stay consistent. Placeholders are numbered by first
  appearance and carry no part of the value, so they cannot be reversed or
  linked across runs.
* Secrets (credentials, tokens, private keys, authorization values) are
  replaced before anything else, each occurrence with its own number. A field
  or ``name=value`` whose name ends in a secret word (``db_password``,
  ``AWS_SECRET_ACCESS_KEY``, ``authToken``) is a secret, and so is every value inside a
  secret field such as a ``credentials`` object. In text, an authorization field is a
  secret whether its name and value are quoted (``"authorization": "..."``) or not. Their values are not kept
  anywhere and are never resolved back.
* Placeholders and refusals never contain a masked value, and nothing here
  logs.
* An unknown policy, an attempt to unmask secrets, or a value still found
  after masking is refused (fail closed); nothing is returned to send.
* Structured facts the Advisor explains (versions, vulnerability, advisory and
  component identifiers, closed-vocabulary codes, numbers) stay readable, and
  the caller's input is never modified. An address or host-name guess spelled
  like a package fact (a component name or a segment of a purl) or a version
  in the same input is not masked anywhere, so ``com.example.core`` in a
  question leaves the component facts intact.

Detection is best effort for free text: an unusual name or a value inside an
encoded blob can be missed. Values the server knows (site, asset and sensor
records, identifier fields) are always masked when their class is, even inside
a fact, so an asset named like a component masks that component's name too.
Known values and terms are matched in their own spelling and case-insensitively;
a match that cannot be traced back to a claimed value refuses the input.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

POLICY_VERSION = "oaw.ai-masking.policy.v1"

# Order is the precedence used when one value belongs to several masked
# classes: the more specific class names the placeholder.
MASKING_CLASSES: tuple[str, ...] = (
    "secrets",
    "email_addresses",
    "ip_addresses",
    "hardware_addresses",
    "hostnames",
    "usernames",
    "asset_identifiers",
    "site_names",
    "operator_terms",
)
LOCKED_CLASSES = frozenset({"secrets"})
# Input that already looks like a placeholder is always masked, so an issued
# placeholder can only ever refer to one masked value.
RESERVED_CLASS = "reserved"
MAX_OPERATOR_TERMS = 200
MIN_TERM_LENGTH = 3
MAX_TERM_LENGTH = 128
# Shorter values are masked only where a whole string equals them, never
# inside longer text.
MIN_SUBSTITUTION_LENGTH = 3

_PREFIX = {
    "email_addresses": "EMAIL",
    "hardware_addresses": "MAC",
    "hostnames": "HOST",
    "usernames": "USER",
    "asset_identifiers": "ASSET",
    "site_names": "SITE",
    "operator_terms": "TERM",
    RESERVED_CLASS: "RESERVED",
}
_RANK = {name: index for index, name in enumerate((RESERVED_CLASS, *MASKING_CLASSES))}
_TOKEN = re.compile(
    r"(?<![A-Za-z0-9_])(?:HOST|IP_PRIV|IP_PUB|NET_PRIV|NET_PUB|MAC|EMAIL|USER|ASSET|SITE|TERM|SECRET|RESERVED)_[0-9]+"
    r"(?![A-Za-z0-9_])"
)
_SECRET_TOKEN = re.compile(r"^SECRET_[0-9]+$")
# A captured secret value that already begins with a secret placeholder was masked before.
_MASKED_SECRET = re.compile(r"^SECRET_[0-9]+(?![A-Za-z0-9_])")
# ``SECRET_n@`` is what remains of URL credentials; it is neither an e-mail address nor part of a host.
_TOKEN_AT = re.compile(_TOKEN.pattern + "@")


class MaskingRefused(ValueError):
    """A bounded, value-free refusal: nothing may be sent."""

    def __init__(self, code: str, summary: str, *, status: int = 400) -> None:
        super().__init__(summary)
        self.code = code
        self.summary = summary
        self.status = status


@dataclass(frozen=True)
class MaskingPolicy:
    version: str
    classes: tuple[tuple[str, bool], ...]
    operator_terms: tuple[str, ...]

    def masked(self, masking_class: str) -> bool:
        if masking_class in LOCKED_CLASSES or masking_class == RESERVED_CLASS:
            return True
        return dict(self.classes).get(masking_class, True)


@dataclass(frozen=True)
class Placeholder:
    token: str
    masking_class: str
    kind: str | None = None


@dataclass(frozen=True)
class MaskedInput:
    question: str
    context: Any
    placeholders: tuple[Placeholder, ...]
    class_counts: Mapping[str, int]
    unmasked_classes: tuple[str, ...]


def parse_masking_policy(value: Any) -> MaskingPolicy:
    """The policy to apply. ``None`` masks every class; anything unknown is refused."""

    if value is None:
        return MaskingPolicy(POLICY_VERSION, tuple((name, True) for name in MASKING_CLASSES), ())
    if not isinstance(value, dict):
        raise MaskingRefused("masking_policy_invalid", "the masking policy must be an object")
    if set(value) - {"version", "classes", "operator_terms"} or value.get("version") != POLICY_VERSION:
        raise MaskingRefused("masking_policy_unknown", "the masking policy is not a known version")
    classes = value.get("classes", {})
    if not isinstance(classes, dict):
        raise MaskingRefused("masking_policy_invalid", "masking classes must be an object")
    if set(classes) - set(MASKING_CLASSES):
        raise MaskingRefused("masking_policy_unknown", "the masking policy names an unknown class")
    if any(type(flag) is not bool for flag in classes.values()):
        raise MaskingRefused("masking_policy_invalid", "each masking class must be true or false")
    if any(classes.get(name) is False for name in LOCKED_CLASSES):
        raise MaskingRefused("masking_policy_locked", "secrets are always masked")
    terms = value.get("operator_terms", [])
    if not isinstance(terms, list) or len(terms) > MAX_OPERATOR_TERMS:
        raise MaskingRefused("masking_policy_invalid", "operator terms must be a list of at most 200 terms")
    kept: list[str] = []
    seen: set[str] = set()
    for term in terms:
        if not isinstance(term, str):
            raise MaskingRefused("masking_policy_invalid", "each operator term must be text")
        cleaned = term.strip()
        if (not MIN_TERM_LENGTH <= len(cleaned) <= MAX_TERM_LENGTH
                or any(ord(character) < 32 or ord(character) == 127 for character in cleaned)):
            raise MaskingRefused("masking_policy_invalid",
                                 "each operator term must be 3 to 128 printable characters")
        if cleaned.casefold() not in seen:
            seen.add(cleaned.casefold())
            kept.append(cleaned)
    return MaskingPolicy(
        POLICY_VERSION,
        tuple((name, classes.get(name, True)) for name in MASKING_CLASSES),
        tuple(kept),
    )


def serialize_model_context(context: Any) -> str:
    """The exact serialization the Advisor provider boundary sends."""

    return json.dumps(context, default=str, sort_keys=True, separators=(",", ":"))


# ----- what is a secret ------------------------------------------------------------

_SECRET_KEYS = frozenset({
    "password", "passwd", "passphrase", "secret", "token", "api_key", "apikey", "access_key", "secret_key",
    "client_secret", "private_key", "authorization", "proxy_authorization", "cookie", "set_cookie", "session_id",
    "sessionid", "credential", "credentials", "bearer_token", "access_token", "refresh_token", "id_token",
    "pwd", "pass",
})
# A field whose name ends in one of these words holds a secret too (``db_password``, ``aws_secret_access_key``).
# Only the end of the name counts, so metadata such as ``credential_status`` or ``token_count`` stays readable.
_SECRET_KEY_TAILS = ("password", "passwd", "passphrase", "secret", "token", "api_key", "apikey", "access_key",
                     "secret_key", "private_key", "credential", "credentials", "cookie", "session_id", "sessionid",
                     "authorization", "pwd", "pass")
# A camelCase hump starts a new word of a name (``authToken`` is ``auth_token``).
_CAMEL_HUMP = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
# The free-text form of the field grammar above: a name may carry prefixes (``AWS_SECRET_ACCESS_KEY``,
# ``db_password``, ``dbPassword``, ``proxyAuthorization``). It starts after a non-name character, and the secret
# word starts after ``_``/``-``, at a camelCase hump or at the start. One lazy run with no nested repetition keeps
# the scan linear. Used inside a case-insensitive pattern; the hump itself is case-sensitive.
_SECRET_NAME_START = (r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]*?"
                      r"(?:(?<=[_-])|(?<![A-Za-z0-9_-])|(?-i:(?<=[a-z0-9])(?=[A-Z])))")
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], str | None], ...] = (
    ("private-key", re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)", re.S), None),
    # The name may be quoted (``"authorization": "..."``, also JSON escaped inside text). A quoted value is masked
    # whole, escapes included; an unterminated one runs to the end of the text, so no part of it is left.
    ("authorization", re.compile(
        r"(?i)" + _SECRET_NAME_START +
        r"authorization\b(?:\\?[\"'])?\s*[:=]\s*"
        r"(?P<v>\\\"(?:(?!\\\")[^\"])*(?:\\\")?|\"(?:[^\"\\]|\\.)*\"?|'(?:[^'\\]|\\.)*'?|"
        r"(?:[A-Za-z][A-Za-z0-9_-]*\s+)?[^\s\"',;]+)"), "v"),
    ("bearer-token", re.compile(
        r"(?i)\b(?:bearer|basic)\s+(?P<v>(?=[A-Za-z0-9._~+/=-]*[0-9+/=])[A-Za-z0-9._~+/=-]{8,})"), "v"),
    # The scheme starts a run of scheme characters and is bounded, so long text is scanned in linear time.
    ("url-credential", re.compile(r"(?i)(?<![a-z0-9+.-])[a-z][a-z0-9+.-]{0,31}://(?P<v>[^/\s@:]+:[^/\s@]+)@"), "v"),
    ("credential", re.compile(
        # The secret words are the field grammar's tails; ``authorization`` has its own value grammar above.
        r"(?i)" + _SECRET_NAME_START +
        r"(?:password|passwd|passphrase|pwd|(?<=[A-Za-z0-9_-])pass|secret|token|api[_-]?key|apikey|access[_-]?key|"
        r"secret[_-]?key|credentials?|"
        r"client[_-]?secret|session[_-]?id|sessionid|cookie|private[_-]?key)\b[\"']?\s*[:=]\s*"
        r"(?P<v>\"[^\"]*\"|'[^']*'|[^\s,;&\"']+)"), "v"),
    ("signed-token", re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"), None),
    ("access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), None),
    ("access-token", re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|"
        r"glpat-[A-Za-z0-9_-]{20,})"), None),
)

# ----- what is an identifier -------------------------------------------------------

_IDENTIFIER_KEYS: dict[str, str] = {
    **{key: "hostnames" for key in ("hostname", "host_name", "host", "fqdn", "dns_name", "domain",
                                    "domain_name")},
    **{key: "ip_addresses" for key in ("ip", "ip_address", "primary_ip", "ipv4", "ipv6", "address",
                                       "addresses", "ip_addresses", "source_ip", "destination_ip")},
    **{key: "hardware_addresses" for key in ("mac", "mac_address", "hardware_address", "mac_addresses")},
    **{key: "usernames" for key in ("user", "username", "user_name", "owner", "owner_name", "account_name",
                                    "logged_in_user", "last_logged_on_user")},
    **{key: "email_addresses" for key in ("email", "email_address", "owner_email")},
    **{key: "asset_identifiers" for key in ("asset_id", "asset_key", "sensor_id", "agent_id", "source_agent_id",
                                            "source_sensor_id", "sensor_name", "display_name", "serial",
                                            "serial_number")},
    **{key: "site_names" for key in ("site_id", "site_name")},
}
# Structured facts the Advisor explains. Pattern heuristics that could misread them (an IP-like version,
# a dotted package name) do not run here; secrets, e-mail and hardware addresses, and every value the
# server knows to be an identifier are still masked.
_FACT_KEYS = frozenset({
    "cve", "cve_id", "cwe", "cwe_id", "advisory_id", "kev_record_id", "purl", "cpe", "component_name",
    "component_id", "package_name", "product", "vendor", "ecosystem", "observed_name", "rule_id", "match_id",
    "finding_id", "classification_id", "catalog_id", "activation_id", "evaluation_id", "run_id",
})
# Server-issued closed-vocabulary codes stay readable when they are plain codes.
_VOCABULARY_KEYS = frozenset({
    "category", "severity", "status", "freshness", "data_freshness", "management_status", "delivery_state",
    "kind", "protocol", "evidence_type", "authority", "source_authority", "data_state", "compatibility_status",
    "ingestion_adapter_type", "mode", "agent_type", "classification_status",
})
_VOCABULARY = re.compile(r"^[a-z0-9]+(?:[-_][a-z0-9]+)*$")

_EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}"
                    r"(?![A-Za-z0-9-])")
_MAC = re.compile(
    r"(?<![0-9A-Fa-f:.-])(?:[0-9A-Fa-f]{2}(?P<s>[:-])[0-9A-Fa-f]{2}(?:(?P=s)[0-9A-Fa-f]{2}){4}"
    r"|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4})(?![0-9A-Fa-f:-]|\.[0-9A-Fa-f])"
)
# A sentence-final period ends an address; a prefix length that is too long leaves the address itself to mask.
_IPV4 = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/[0-9]{1,2})?(?![0-9]|\.[0-9])")
# An IPv6 address may end in a dotted quad (``::ffff:10.0.0.1``).
_IPV6 = re.compile(
    r"(?<![0-9A-Za-z:.])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9A-Fa-f]{0,4})"
    r"(?:/[0-9]{1,3})?(?![0-9A-Za-z:]|\.[0-9])"
)
_DOTTED_QUAD = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}")
# Labels before the last may hold ``_`` (``my_host.corp.example``, ``_ldap._tcp.dc.example``).
_HOSTNAME = re.compile(
    r"(?<![A-Za-z0-9_.@-])(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)+[A-Za-z][A-Za-z0-9-]{0,61}"
    r"[A-Za-z0-9](?![A-Za-z0-9_-]|\.[A-Za-z0-9])"
)


def _key_name(key: str | None) -> str:
    return (key or "").strip().casefold().replace("-", "_")


def _is_secret_key(key: str | None) -> bool:
    name = _key_name(_CAMEL_HUMP.sub("_", key or ""))
    return name in _SECRET_KEYS or any(name.endswith("_" + tail) for tail in _SECRET_KEY_TAILS)


def _is_fact(key: str | None) -> bool:
    name = _key_name(key)
    return name in _FACT_KEYS or "version" in name


def _is_vocabulary(key: str | None, text: str) -> bool:
    return _key_name(key) in _VOCABULARY_KEYS and bool(_VOCABULARY.fullmatch(text))


@dataclass
class _State:
    policy: MaskingPolicy
    secret_count: int = 0
    # "class NUL canonical value" -> class, and each casefolded text form -> the key that masks it.
    # Secrets never enter these maps.
    classes: dict[str, str] = field(default_factory=dict)
    forms: dict[str, str] = field(default_factory=dict)
    tokens: dict[str, str] = field(default_factory=dict)
    counters: dict[str, int] = field(default_factory=dict)
    order: list[Placeholder] = field(default_factory=list)
    pattern: re.Pattern[str] | None = None
    short: dict[str, str] = field(default_factory=dict)
    # Each casefolded form -> the spellings it was claimed with, and each matchable spelling -> its form.
    # Regular expressions fold case one character at a time, so ``ß`` and ``İ`` need their own spellings.
    spellings: dict[str, set[str]] = field(default_factory=dict)
    alternatives: dict[str, str] = field(default_factory=dict)
    # Casefolded package and version facts, which an address or host-name guess never claims.
    facts: frozenset[str] = frozenset()


# ----- secrets ------------------------------------------------------------------------


def _secret(state: _State, kind: str) -> str:
    state.secret_count += 1
    token = f"SECRET_{state.secret_count}"
    state.order.append(Placeholder(token, "secrets", kind))
    return token


def _strip_secrets(text: str, key: str | None, state: _State, inside: bool = False) -> str:
    """Replace every secret in ``text``. The value is dropped at once and never recorded.

    ``inside`` is true below a secret field, such as each value of a ``credentials`` object.
    """

    if (inside or _is_secret_key(key)) and text and not _SECRET_TOKEN.fullmatch(text):
        return _secret(state, "credential-field")
    for kind, pattern, group in _SECRET_PATTERNS:
        def replace(match: re.Match[str], kind: str = kind, group: str | None = group) -> str:
            value = match.group(group) if group else match.group(0)
            if _MASKED_SECRET.match(value.strip("\"'")):
                return match.group(0)
            token = _secret(state, kind)
            if group is None:
                return token
            start, end = match.span(group)
            offset = match.start()
            return match.group(0)[: start - offset] + token + match.group(0)[end - offset:]

        text = pattern.sub(replace, text)
    return text


def _secret_left(text: str, key: str | None, inside: bool = False) -> bool:
    if (inside or _is_secret_key(key)) and text and not _SECRET_TOKEN.fullmatch(text):
        return True
    for _, pattern, group in _SECRET_PATTERNS:
        for match in pattern.finditer(text):
            value = match.group(group) if group else match.group(0)
            if not _MASKED_SECRET.match(value.strip("\"'")):
                return True
    return False


# ----- identifiers ---------------------------------------------------------------------


def _ip(value: str) -> tuple[str, str] | None:
    """(canonical form, placeholder prefix) of an address or network, or None."""

    address_text, slash, prefix = value.partition("/")
    if _DOTTED_QUAD.fullmatch(address_text):
        # Leading zeros (``010.0.0.1``) are read as decimal, which ``ipaddress`` refuses.
        value = ".".join(str(int(part)) for part in address_text.split(".")) + slash + prefix
    try:
        if "/" in value:
            network = ipaddress.ip_network(value, strict=False)
            scope = "PUB" if network.is_global else "PRIV"
            return f"{network.network_address}/{network.prefixlen}", f"NET_{scope}"
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    return str(address), "IP_PUB" if address.is_global else "IP_PRIV"


def _mac(value: str) -> str | None:
    digits = re.sub(r"[^0-9A-Fa-f]", "", value)
    if len(digits) != 12 or not _MAC.fullmatch(value):
        return None
    return digits.casefold()


def _canonical(masking_class: str, value: str) -> str | None:
    if masking_class == "ip_addresses":
        parsed = _ip(value)
        return parsed[0] if parsed else None
    if masking_class == "hardware_addresses":
        return _mac(value)
    if masking_class == "hostnames":
        return value.rstrip(".").casefold()
    return value.casefold()


def _found(text: str, key: str | None, *, include_reserved: bool = True,
           facts: frozenset[str] = frozenset()) -> list[tuple[str, str]]:
    """(class, text form) of every identifier a pattern finds in ``text``.

    An address or host-name guess that is spelled like a package or version fact (``facts``) is not one.
    """

    found: list[tuple[str, str]] = []
    if include_reserved:
        found.extend((RESERVED_CLASS, match.group(0)) for match in _TOKEN.finditer(text))
    text = _TOKEN_AT.sub(" ", text)
    found.extend(("email_addresses", match.group(0)) for match in _EMAIL.finditer(text))
    found.extend(("hardware_addresses", match.group(0)) for match in _MAC.finditer(text))
    if not _is_fact(key):
        for pattern in (_IPV4, _IPV6):
            for match in pattern.finditer(text):
                value = match.group(0)
                if _ip(value) is None and "/" in value:
                    value = value.split("/", 1)[0]
                if (re.search(r"[0-9A-Fa-f]", value) and _ip(value) is not None
                        and value.casefold() not in facts):
                    found.append(("ip_addresses", value))
        without_email = _EMAIL.sub(" ", text)
        found.extend(("hostnames", match.group(0)) for match in _HOSTNAME.finditer(without_email)
                     if match.group(0).casefold() not in facts)
    return found


def _priority(state: _State, key: str) -> tuple[int, int]:
    masking_class = state.classes[key]
    return (0 if state.policy.masked(masking_class) else 1, _RANK[masking_class])


def _claim(state: _State, masking_class: str, value: str) -> None:
    """Record ``value`` as a ``masking_class`` value.

    A text form claimed by several classes takes the most specific masked
    class, so a disabled class never leaves readable what another masked
    class covers.
    """

    value = value.strip()
    canonical = _canonical(masking_class, value) if value else None
    if canonical is None:
        return
    key = f"{masking_class}\x00{canonical}"
    state.classes[key] = masking_class
    form = value.casefold()
    state.spellings.setdefault(form, set()).add(value)
    current = state.forms.get(form)
    if current is None or _priority(state, key) < _priority(state, current):
        state.forms[form] = key


def _walk(value: Any, key: str | None, visit) -> Any:  # noqa: ANN001
    if isinstance(value, str):
        return visit(value, key)
    if isinstance(value, list):
        return [_walk(item, key, visit) for item in value]
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for item_key, item in value.items():
            new_key = visit(item_key, None)
            result[new_key] = _walk(item, item_key, visit)
        return result
    return value


def _walk_secrets(value: Any, key: str | None, visit, inside: bool = False) -> Any:  # noqa: ANN001
    """Like ``_walk``, also telling ``visit`` whether a secret field encloses the text. Keys are not secrets."""

    inside = inside or _is_secret_key(key)
    if isinstance(value, str):
        return visit(value, key, inside)
    if isinstance(value, list):
        return [_walk_secrets(item, key, visit, inside) for item in value]
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for item_key, item in value.items():
            new_key = visit(item_key, None, False)
            result[new_key] = _walk_secrets(item, item_key, visit, inside)
        return result
    return value


def _harvest(text: str, key: str | None, state: _State) -> str:
    name = _key_name(key)
    if name in _IDENTIFIER_KEYS and not _TOKEN.fullmatch(text.strip()):
        _claim(state, _IDENTIFIER_KEYS[name], text)
    for masking_class, value in _found(text, key, include_reserved=False, facts=state.facts):
        _claim(state, masking_class, value)
    return text


# Package facts whose dotted names a host-name guess could misread, and the characters that split them
# into segments (``pkg:maven/com.example.core/core@2.9``).
_PACKAGE_FACT_KEYS = frozenset({"purl", "cpe", "component_name", "component_id", "package_name", "product",
                                "vendor", "ecosystem", "observed_name"})
_FACT_SEGMENT_SPLIT = re.compile(r"[^A-Za-z0-9._-]+")


def _fact_texts(context: Any) -> frozenset[str]:
    """Casefolded package-fact values and segments, and version values, in ``context``."""

    texts: set[str] = set()

    def visit(text: str, key: str | None) -> str:
        name = _key_name(key)
        if name in _PACKAGE_FACT_KEYS:
            texts.add(text.strip().casefold())
            texts.update(segment.casefold() for segment in _FACT_SEGMENT_SPLIT.split(text) if segment)
        elif "version" in name:
            texts.add(text.strip().casefold())
        return text

    _walk(context, None, visit)
    return frozenset(texts)


def _prepare(state: _State) -> None:
    long_forms = [form for form, key in state.forms.items()
                  if state.policy.masked(state.classes[key]) and len(form) >= MIN_SUBSTITUTION_LENGTH]
    state.short = {form: key for form, key in state.forms.items()
                   if state.policy.masked(state.classes[key]) and len(form) < MIN_SUBSTITUTION_LENGTH}
    state.alternatives = {}
    for form in long_forms:
        for spelling in (form, *state.spellings.get(form, ())):
            state.alternatives.setdefault(spelling, form)
    if state.alternatives:
        ordered = sorted(state.alternatives, key=lambda spelling: (-len(spelling), spelling))
        state.pattern = re.compile(
            r"(?<![A-Za-z0-9_])(?:" + "|".join(re.escape(spelling) for spelling in ordered) + r")(?![A-Za-z0-9_])",
            re.IGNORECASE,
        )


def _form_key(state: _State, matched: str) -> str:
    """The key that masks a substitution match. A match no claimed form explains is refused, value-free."""

    form = state.alternatives.get(matched) or state.alternatives.get(matched.casefold())
    if form is None:
        form = next((candidate for spelling, candidate in state.alternatives.items()
                     if re.fullmatch(re.escape(spelling), matched, re.IGNORECASE)), None)
    key = state.forms.get(form) if form is not None else None
    if key is None:
        raise MaskingRefused("masking_verification_failed", "masking could not be verified; nothing was prepared",
                             status=500)
    return key


def _token(state: _State, key: str) -> str:
    token = state.tokens.get(key)
    if token is not None:
        return token
    masking_class = state.classes[key]
    canonical = key.split("\x00", 1)[1]
    suffix = ""
    if masking_class == "ip_addresses":
        _, prefix = _ip(canonical)  # type: ignore[misc]
        if "/" in canonical:
            suffix = "/" + canonical.rsplit("/", 1)[1]
    else:
        prefix = _PREFIX[masking_class]
    state.counters[prefix] = state.counters.get(prefix, 0) + 1
    token = f"{prefix}_{state.counters[prefix]}"
    state.tokens[key] = token + suffix
    state.order.append(Placeholder(token + suffix, masking_class))
    return state.tokens[key]


def _replace_values(text: str, state: _State) -> str:
    """Replace every masked value in ``text`` with its placeholder."""

    whole = state.short.get(text.strip().casefold())
    if whole is not None:
        return _token(state, whole)
    if state.pattern is None:
        return text
    return state.pattern.sub(lambda match: _token(state, _form_key(state, match.group(0))), text)


def _mask_text(text: str, key: str | None, state: _State) -> str:
    if _is_vocabulary(key, text):
        return text
    return _replace_values(text, state)


def _leftover(text: str, key: str | None, state: _State, issued: set[str]) -> bool:
    """Whether masked ``text`` still holds a value of a masked class."""

    if _is_vocabulary(key, text):
        return False
    neutral = _TOKEN.sub(lambda match: " " if match.group(0) in issued else match.group(0), text)
    name = _key_name(key)
    if name in _IDENTIFIER_KEYS and state.policy.masked(_IDENTIFIER_KEYS[name]):
        if neutral.strip() and _canonical(_IDENTIFIER_KEYS[name], neutral) is not None:
            return True
    if any(state.policy.masked(masking_class) for masking_class, _ in _found(neutral, key, facts=state.facts)):
        return True
    if state.pattern is not None and state.pattern.search(neutral):
        return True
    return neutral.strip().casefold() in state.short


def _reserve(text: str, state: _State) -> str:
    """Replace input that already looks like a placeholder, so each issued placeholder means one value."""

    def replace(match: re.Match[str]) -> str:
        key = f"{RESERVED_CLASS}\x00{match.group(0)}"
        state.classes[key] = RESERVED_CLASS
        return _token(state, key)

    return _TOKEN.sub(replace, text)


def _secret_scalars(value: Any, key: str | None = None, inside: bool = False) -> Any:
    """Numbers in or below a secret field are secrets too: make them text so they are replaced."""

    inside = inside or _is_secret_key(key)
    if isinstance(value, dict):
        return {item_key: _secret_scalars(item, item_key, inside) for item_key, item in value.items()}
    if isinstance(value, list):
        return [_secret_scalars(item, key, inside) for item in value]
    if isinstance(value, (int, float)) and not isinstance(value, bool) and inside:
        return str(value)
    return value


def known_identifiers(records: Iterable[Any]) -> list[tuple[str, str]]:
    """(class, value) of every identifier field in server records, such as the site's assets and sensors."""

    found: list[tuple[str, str]] = []

    def visit(text: str, key: str | None) -> str:
        name = _key_name(key)
        if name in _IDENTIFIER_KEYS and text.strip():
            found.append((_IDENTIFIER_KEYS[name], text))
        return text

    for record in records:
        _walk(json.loads(serialize_model_context(record)), None, visit)
    return found


def mask_model_input(
    *,
    question: str,
    context: Mapping[str, Any],
    policy: MaskingPolicy,
    known: Iterable[tuple[str, str]] = (),
) -> MaskedInput:
    """Mask ``question`` and ``context`` under ``policy``.

    ``known`` adds (class, value) pairs the server already holds, such as the
    site's name, so they are masked even where no pattern would find them.
    The result holds placeholders and their classes only, never values.
    """

    try:
        canonical_context = json.loads(serialize_model_context(context))
    except (TypeError, ValueError) as exc:
        raise MaskingRefused("masking_input_invalid", "the model input could not be prepared", status=422) from exc
    state = _State(policy)
    canonical_context = _secret_scalars(canonical_context)

    # 0. Input that already looks like a placeholder.
    question = _reserve(question, state)
    canonical_context = _walk(canonical_context, None, lambda text, key: _reserve(text, state))

    # 1. Secrets, always, before anything else is looked at.
    question = _strip_secrets(question, None, state)
    canonical_context = _walk_secrets(canonical_context, None,
                                      lambda text, key, inside: _strip_secrets(text, key, state, inside))

    # 2. Every identifier: values the server knows, identifier fields, operator terms and patterns.
    state.facts = _fact_texts(canonical_context)
    for masking_class, value in known:
        if masking_class in MASKING_CLASSES and masking_class not in LOCKED_CLASSES and isinstance(value, str):
            _claim(state, masking_class, value)
    for term in policy.operator_terms:
        _claim(state, "operator_terms", term)
    _harvest(question, None, state)
    _walk(canonical_context, None, lambda text, key: _harvest(text, key, state))
    _prepare(state)

    # 3. Replace, numbering placeholders by first appearance.
    masked_question = _replace_values(question, state)
    masked_context = _walk(canonical_context, None, lambda text, key: _mask_text(text, key, state))

    # 4. Verify: no secret and no value of a masked class may remain.
    issued = {item.token.split("/", 1)[0] for item in state.order}
    texts: list[tuple[str, str | None, bool]] = [(masked_question, None, False)]
    _walk_secrets(masked_context, None, lambda text, key, inside: texts.append((text, key, inside)) or text)
    for text, key, inside in texts:
        if _secret_left(text, key, inside) or _leftover(text, key, state, issued):
            raise MaskingRefused("masking_verification_failed",
                                 "masking could not be verified; nothing was prepared", status=500)

    counts: dict[str, int] = {}
    for item in state.order:
        counts[item.masking_class] = counts.get(item.masking_class, 0) + 1
    return MaskedInput(
        question=masked_question,
        context=masked_context,
        placeholders=tuple(state.order),
        class_counts=counts,
        unmasked_classes=tuple(name for name in MASKING_CLASSES if not policy.masked(name)),
    )
