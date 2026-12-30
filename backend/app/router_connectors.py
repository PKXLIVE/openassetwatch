"""Provider-independent router connector framework (EXPERIMENTAL).

A router connector signs in to a router or mesh-network provider account on behalf of an operator, lets the
operator choose one network, and then collects that network's read-only inventory on a schedule. Every provider
implements the same small contract; nothing outside a provider module knows provider wire formats.

Contract (``RouterProvider``):

- ``descriptor()``: id, display name, sign-in method and declared capabilities.
- ``start_sign_in(login)``: request a verification code; returns opaque provisional session material.
- ``complete_sign_in(session, code)``: confirm the code; returns opaque session material.
- ``list_networks(session)``: networks the account can read.
- ``collect(session, network_ref)``: one read-only snapshot, returned as provider-shaped data and then
  validated here by ``validate_snapshot`` into the fixed OpenAssetWatch snapshot vocabulary. A provider never
  writes to the router: no configuration change, reboot or network-setting operation exists in the contract.
- ``sign_out(session)``: best-effort session end on disconnect.

Providers raise ``ProviderError`` with a fixed code; provider response text is never propagated. Session
material is opaque to the framework and is only sealed (``router_connectors_secrets``).

Provider modules. Built-in providers are the synthetic test provider (enabled only by an explicit test flag).
A deployment can add provider modules from one fixed, read-only directory, each named explicitly in
``OPENASSETWATCH_ROUTER_CONNECTOR_PROVIDERS``. Nothing is loaded by default, from any other path, or by
discovery; a module must expose ``PROVIDER`` implementing the contract.
"""

from __future__ import annotations

import importlib.util
import ipaddress
import os
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

PROVIDER_ID = re.compile(r"^[a-z][a-z0-9-]{1,31}$")
NETWORK_REF = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
MAC = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")
CODE = re.compile(r"^[0-9]{4,10}$")
ERROR_CODE = re.compile(r"^[a-z0-9_]{1,64}$")
MODULE_NAME = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
PROVIDER_DIR_ENV = "OPENASSETWATCH_ROUTER_CONNECTOR_PROVIDER_DIR"
PROVIDERS_ENV = "OPENASSETWATCH_ROUTER_CONNECTOR_PROVIDERS"
SYNTHETIC_ENV = "OPENASSETWATCH_ROUTER_CONNECTOR_SYNTHETIC"
DEFAULT_PROVIDER_DIR = "/opt/openassetwatch/router-providers"
MAX_DEVICES = 2000
MAX_NODES = 64
MAX_FORWARDS = 256
MAX_RESERVATIONS = 512
MAX_NETWORKS = 32
_TEXT = re.compile(r"^[^\x00-\x1f\x7f]{1,120}$")
CAPABILITIES = frozenset({
    "devices", "device-status", "device-classification", "connection-type", "guest-membership", "mesh-nodes",
    "firmware", "topology", "port-forwarding", "dhcp-reservations", "upnp-setting", "upnp-mappings",
    "security-settings",
})


class ProviderError(Exception):
    """A provider refusal with a fixed code. ``reauthorize`` means the session is no longer accepted."""

    def __init__(self, code: str, *, retryable: bool = False, reauthorize: bool = False) -> None:
        super().__init__(code)
        self.code = code if ERROR_CODE.fullmatch(code or "") else "provider_error"
        self.retryable = retryable
        self.reauthorize = reauthorize


@dataclass(frozen=True)
class ProviderDescriptor:
    provider_id: str
    display_name: str
    sign_in: str  # "verification-code"
    login_hint: str
    capabilities: frozenset[str]
    unsupported: frozenset[str]
    support_status: str  # "experimental-unofficial" | "synthetic"
    limitations: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {"provider_id": self.provider_id, "display_name": self.display_name, "sign_in": self.sign_in,
                "login_hint": self.login_hint, "capabilities": sorted(self.capabilities),
                "unsupported": sorted(self.unsupported), "support_status": self.support_status,
                "limitations": list(self.limitations)}


@dataclass(frozen=True)
class Network:
    network_ref: str
    name: str


class RouterProvider(Protocol):
    def descriptor(self) -> ProviderDescriptor: ...
    def start_sign_in(self, login: str) -> str: ...
    def complete_sign_in(self, session: str, code: str) -> str: ...
    def list_networks(self, session: str) -> list[Network]: ...
    def collect(self, session: str, network_ref: str) -> dict[str, Any]: ...
    def sign_out(self, session: str) -> None: ...


# --- snapshot validation: the fixed vocabulary every provider output is reduced to -------------------------

def _flag(value: Any) -> bool | None:
    return value if type(value) is bool else None


def _label(value: Any, limit: int = 120) -> str | None:
    if type(value) is not str:
        return None
    value = value.strip()
    return value[:limit] if value and _TEXT.fullmatch(value[:limit]) else None


def unicast_mac(value: Any) -> str | None:
    if type(value) is not str:
        return None
    value = value.strip().lower().replace("-", ":")
    if not MAC.fullmatch(value) or value == "00:00:00:00:00:00" or int(value[:2], 16) & 1:
        return None
    return value


def host_address(value: Any) -> str | None:
    if type(value) is not str or "%" in value or "/" in value:
        return None
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if address.is_unspecified or address.is_loopback or address.is_multicast or address.is_reserved:
        return None
    return str(address)


def _port(value: Any) -> int | None:
    return value if type(value) is int and 1 <= value <= 65535 else None


def _time(value: Any) -> str | None:
    if type(value) is not str:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            return None
        return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    except (ValueError, OverflowError):
        return None


def _rows(value: Any, limit: int, code: str) -> list[dict[str, Any]]:
    if value is None:
        return []
    if type(value) is not list or len(value) > limit:
        raise ProviderError(code)
    return [row for row in value if type(row) is dict]


def validate_snapshot(raw: Any, *, network_ref: str) -> dict[str, Any]:
    """Reduce provider output to the fixed snapshot vocabulary. Unknown fields are dropped, never passed through;
    a value of the wrong type becomes unknown (null). Nothing is inferred or fabricated."""

    if type(raw) is not dict:
        raise ProviderError("snapshot_not_object")
    net = raw.get("network") if type(raw.get("network")) is dict else {}
    guest = net.get("guest_network") if type(net.get("guest_network")) is dict else {}
    firmware = net.get("firmware") if type(net.get("firmware")) is dict else {}
    network = {
        "network_ref": network_ref,
        "name": _label(net.get("name")),
        "status": _label(net.get("status"), 40),
        "gateway_ip": host_address(net.get("gateway_ip")),
        "wan_ip": host_address(net.get("wan_ip")),
        "upnp_enabled": _flag(net.get("upnp_enabled")),
        "ipv6_enabled": _flag(net.get("ipv6_enabled")),
        "wpa3_enabled": _flag(net.get("wpa3_enabled")),
        "band_steering_enabled": _flag(net.get("band_steering_enabled")),
        "dns_mode": _label(net.get("dns_mode"), 40),
        "guest_network": {"enabled": _flag(guest.get("enabled")), "name": _label(guest.get("name"))},
        "firmware": {"current": _label(firmware.get("current"), 60), "target": _label(firmware.get("target"), 60),
                     "update_available": _flag(firmware.get("update_available"))},
    }
    nodes = []
    for row in _rows(raw.get("nodes"), MAX_NODES, "too_many_nodes"):
        nodes.append({
            "node_ref": _label(row.get("node_ref"), 64), "mac": unicast_mac(row.get("mac")),
            "ip": host_address(row.get("ip")), "model": _label(row.get("model"), 60),
            "location": _label(row.get("location"), 60), "firmware": _label(row.get("firmware"), 60),
            "gateway": _flag(row.get("gateway")), "wired_backhaul": _flag(row.get("wired_backhaul")),
            "online": _flag(row.get("online")),
            "connected_clients": row.get("connected_clients") if type(row.get("connected_clients")) is int
            and 0 <= row["connected_clients"] <= MAX_DEVICES else None,
        })
    devices = []
    seen: set[str] = set()
    for row in _rows(raw.get("devices"), MAX_DEVICES, "too_many_devices"):
        mac = unicast_mac(row.get("mac"))
        if mac is not None and mac in seen:
            continue
        if mac is not None:
            seen.add(mac)
        ips = row.get("ips") if type(row.get("ips")) is list else []
        addresses = sorted({a for a in (host_address(v) for v in ips[:16]) if a})
        primary = host_address(row.get("ip"))
        if primary and primary not in addresses:
            addresses.insert(0, primary)
        connection = row.get("connection_type")
        devices.append({
            "mac": mac, "ip": primary or (addresses[0] if addresses else None), "ips": addresses[:16],
            "hostname": _label(row.get("hostname"), 120), "nickname": _label(row.get("nickname")),
            "manufacturer": _label(row.get("manufacturer"), 80), "device_type": _label(row.get("device_type"), 60),
            "online": _flag(row.get("online")),
            "connection_type": connection if connection in {"wired", "wireless"} else None,
            "guest": _flag(row.get("guest")), "node_location": _label(row.get("node_location"), 60),
            "band": _label(row.get("band"), 20), "first_seen": _time(row.get("first_seen")),
            "last_seen": _time(row.get("last_seen")),
        })
    forwards = []
    for row in _rows(raw.get("port_forwards"), MAX_FORWARDS, "too_many_forwards"):
        protocol = row.get("protocol")
        forwards.append({"ip": host_address(row.get("ip")), "external_port": _port(row.get("external_port")),
                         "internal_port": _port(row.get("internal_port")),
                         "protocol": protocol if protocol in {"tcp", "udp", "both"} else None,
                         "enabled": _flag(row.get("enabled")), "description": _label(row.get("description"), 80)})
    reservations = []
    for row in _rows(raw.get("reservations"), MAX_RESERVATIONS, "too_many_reservations"):
        reservations.append({"ip": host_address(row.get("ip")), "mac": unicast_mac(row.get("mac")),
                             "description": _label(row.get("description"), 80)})
    unsupported = raw.get("unsupported") if type(raw.get("unsupported")) is list else []
    return {
        "schema_version": "oaw.router-snapshot.v1",
        "network": network,
        "nodes": nodes,
        "devices": devices,
        "port_forwards": forwards,
        "reservations": reservations,
        "upnp_mappings": None,  # unknown unless a provider explicitly supports them (none do yet)
        "unsupported": sorted({c for c in unsupported if type(c) is str and c in CAPABILITIES}),
    }


# --- synthetic provider: deterministic, offline; enabled only by an explicit test flag --------------------

class SyntheticProvider:
    """Offline provider for tests and isolated qualification. It never contacts a network."""

    LOGIN = "lab@example.invalid"
    CODE = "123456"

    def descriptor(self) -> ProviderDescriptor:
        return ProviderDescriptor(
            provider_id="synthetic-mesh", display_name="Synthetic mesh (test only)", sign_in="verification-code",
            login_hint="Use lab@example.invalid and code 123456", capabilities=frozenset(CAPABILITIES - {"upnp-mappings"}),
            unsupported=frozenset({"upnp-mappings"}), support_status="synthetic",
            limitations=("Synthetic data for testing only.",))

    def start_sign_in(self, login: str) -> str:
        if login != self.LOGIN:
            raise ProviderError("sign_in_refused")
        return "synthetic-provisional-session"

    def complete_sign_in(self, session: str, code: str) -> str:
        if session != "synthetic-provisional-session" or code != self.CODE:
            raise ProviderError("verification_refused")
        return "synthetic-session"

    def list_networks(self, session: str) -> list[Network]:
        if session != "synthetic-session":
            raise ProviderError("session_rejected", reauthorize=True)
        return [Network("net-1001", "Synthetic Home"), Network("net-1002", "Synthetic Lab")]

    def collect(self, session: str, network_ref: str) -> dict[str, Any]:
        if session != "synthetic-session":
            raise ProviderError("session_rejected", reauthorize=True)
        if network_ref not in {"net-1001", "net-1002"}:
            raise ProviderError("network_not_found")
        return {
            "network": {"name": "Synthetic Home", "status": "online", "gateway_ip": "192.0.2.1", "upnp_enabled": True,
                        "guest_network": {"enabled": False}, "firmware": {"current": "v1.0.0", "update_available": False}},
            "nodes": [{"node_ref": "node-1", "mac": "02:00:5e:10:00:01", "ip": "192.0.2.1", "model": "Gateway",
                       "location": "Office", "gateway": True, "online": True, "firmware": "v1.0.0"}],
            "devices": [
                {"mac": "02:00:5e:10:00:10", "ip": "192.0.2.10", "hostname": "synthetic-laptop", "online": True,
                 "connection_type": "wireless", "guest": False, "manufacturer": "Example", "node_location": "Office"},
                {"mac": "02:00:5e:10:00:11", "ip": "192.0.2.11", "nickname": "Printer", "online": False,
                 "connection_type": "wired", "guest": False},
            ],
            "port_forwards": [{"ip": "192.0.2.10", "external_port": 8443, "internal_port": 443, "protocol": "tcp",
                               "enabled": True}],
            "reservations": [],
            "unsupported": ["upnp-mappings"],
        }

    def sign_out(self, session: str) -> None:
        return None


# --- registry ---------------------------------------------------------------------------------------------

@dataclass
class ProviderRegistry:
    providers: dict[str, Any] = field(default_factory=dict)

    def register(self, provider: Any) -> None:
        descriptor = provider.descriptor()
        if not PROVIDER_ID.fullmatch(descriptor.provider_id) or descriptor.provider_id in self.providers:
            raise ValueError("invalid or duplicate router provider id")
        if not descriptor.capabilities <= CAPABILITIES or descriptor.sign_in != "verification-code":
            raise ValueError("router provider declares an unsupported capability or sign-in method")
        self.providers[descriptor.provider_id] = provider

    def get(self, provider_id: str) -> Any:
        provider = self.providers.get(provider_id)
        if provider is None:
            raise ProviderError("provider_unavailable")
        return provider

    def descriptors(self) -> list[dict[str, Any]]:
        return [self.providers[key].descriptor().as_dict() for key in sorted(self.providers)]


def _load_module_provider(directory: Path, name: str) -> Any:
    path = directory / f"{name}.py"
    resolved = path.resolve()
    if resolved.parent != directory or not resolved.is_file():
        raise ValueError("router provider module is not in the provider directory")
    spec = importlib.util.spec_from_file_location(f"oaw_router_provider_{name}", resolved)
    if spec is None or spec.loader is None:
        raise ValueError("router provider module cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.PROVIDER


_REGISTRY: ProviderRegistry | None = None
_REGISTRY_LOCK = threading.Lock()


def build_registry(environ: dict[str, str] | None = None) -> ProviderRegistry:
    env = os.environ if environ is None else environ
    registry = ProviderRegistry()
    if env.get(SYNTHETIC_ENV) == "1":
        registry.register(SyntheticProvider())
    names = [n.strip() for n in (env.get(PROVIDERS_ENV) or "").split(",") if n.strip()]
    if names:
        directory = Path(env.get(PROVIDER_DIR_ENV) or DEFAULT_PROVIDER_DIR).resolve()
        for name in names:
            if not MODULE_NAME.fullmatch(name):
                raise ValueError("invalid router provider module name")
            registry.register(_load_module_provider(directory, name))
    return registry


def registry() -> ProviderRegistry:
    global _REGISTRY
    with _REGISTRY_LOCK:
        if _REGISTRY is None:
            try:
                _REGISTRY = build_registry()
            except Exception as exc:
                import logging

                logging.getLogger(__name__).error("router provider modules failed to load: %s", type(exc).__name__)
                _REGISTRY = ProviderRegistry()
        return _REGISTRY


def set_registry(value: ProviderRegistry | None) -> None:
    """Test seam."""

    global _REGISTRY
    with _REGISTRY_LOCK:
        _REGISTRY = value
