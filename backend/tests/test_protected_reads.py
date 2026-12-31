"""Protected reads (operator access checkpoint 2): route mapping and refusals.

Every read route is pinned here to one of four kinds, so a new read, or a read
moved to another permission, fails this test until the mapping is reviewed:

* site-scoped: an operator session with the read permission, narrowed to the
  sites the operator is granted;
* administrator: an operator session holding a global permission;
* held: default deny for every session until a permission mapping is accepted;
* exempt: public, the operator sign-in routes, or a machine credential.

One public read, the legacy dashboard's agent release metadata, is kept
public by the owner's decision; ``PublicLegacyReadTests`` pins its response.

The shared administrative token is not accepted on any read. The refusals are
checked through a real HTTP server, so the application's error mapping is
exercised; ``test_operator_access_postgres`` covers real sessions and grants.
"""

from __future__ import annotations

import ast
import inspect
import re
import textwrap
import types
import unittest
import unittest.mock
from typing import Any, Callable
from unittest.mock import patch

from fastapi.routing import APIRoute

from app import main, operator_access_api
from app.operator_access import OperatorAccessError
from app.operator_access_api import ADMIN_TOKEN_HEADER, operator_admin_read, operator_read_sites, site_visible
from app.web_monitoring_store import READ_PERMISSIONS
from tests.http_server import LiveServer
from tests.operator_reads import operator_request, operator_session

TOKEN = "test-admin-token"


class ProtectedFaultNoStoreTests(unittest.IsolatedAsyncioTestCase):
    async def test_only_marked_faults_before_response_start_are_constant_no_store(self):
        from app.operator_access_api import PROTECTED_READ_STATE, ProtectedReadNoStoreMiddleware
        import json

        async def receive():
            return {"type": "http.request", "body": b""}

        for mode in ("marked-before-entry", "marked-inside", "already-started",
                     "unmarked", "non-http"):
            with self.subTest(mode=mode):
                messages = []

                async def send(message):
                    messages.append(message)

                scope = {"type": "websocket" if mode == "non-http" else "http",
                         "state": {PROTECTED_READ_STATE: mode in ("marked-before-entry", "non-http")}}

                async def inner(request, _receive, respond):
                    if mode in ("marked-inside", "already-started"):
                        request["state"][PROTECTED_READ_STATE] = True
                    if mode == "already-started":
                        await respond({"type": "http.response.start", "status": 200,
                                       "headers": [(b"Cache-Control", b"public")]})
                    raise RuntimeError("synthetic protected fault marker")

                with self.assertRaisesRegex(RuntimeError, "synthetic protected fault"):
                    await ProtectedReadNoStoreMiddleware(inner)(scope, receive, send)
                starts = [message for message in messages if message["type"] == "http.response.start"]
                if mode in ("unmarked", "non-http"):
                    self.assertEqual(messages, [])
                else:
                    self.assertEqual(len(starts), 1)
                    self.assertIn((b"cache-control", b"no-store"), starts[0]["headers"])
                    if mode == "already-started":
                        self.assertEqual(starts[0]["status"], 200)
                        self.assertEqual(len(messages), 1)
                    else:
                        self.assertEqual(starts[0]["status"], 500)
                        self.assertEqual(json.loads(messages[-1]["body"]),
                                         {"detail": "internal server error"})


_DATABASE_ATTEMPTS: list[str] = []


def _no_database(engine: object, *_: object, **__: object) -> None:
    _DATABASE_ATTEMPTS.append(repr(engine))
    raise AssertionError("test_protected_reads must not reach a database")


def _check_no_database_attempts() -> None:
    # A handler may turn the guard's error into a 500 that a test does not inspect; count every attempt.
    if _DATABASE_ATTEMPTS:
        raise AssertionError(f"{len(_DATABASE_ATTEMPTS)} database connection attempts in an ungated unit test")


def setUpModule() -> None:
    """This module is ungated: every database connection fails, whatever database is configured."""

    _DATABASE_ATTEMPTS.clear()
    guard = patch("sqlalchemy.engine.base.Engine.connect", _no_database)
    guard.start()
    unittest.addModuleCleanup(_check_no_database_attempts)
    unittest.addModuleCleanup(guard.stop)

SITE_SCOPED = {
    "/api/v1/hub/sensors": "inventory.read",
    "/api/v1/sites": "inventory.read",
    "/api/v1/agents": "inventory.read",
    "/api/v1/assets": "inventory.read",
    "/api/v1/collectors": "inventory.read",
    "/api/v1/collectors/inventory/latest": "inventory.read",
    "/api/v1/components": "inventory.read",
    "/api/v1/control-tower/assets": "inventory.read",
    "/api/v1/control-tower/check-ins": "inventory.read",
    "/api/v1/control-tower/summary": "inventory.read",
    "/api/v1/findings": "findings.read",
    "/api/v1/findings/{finding_id}": "findings.read",
    "/api/v1/risk/summary": "findings.read",
    "/api/v1/risk/assets/{asset_id}": "findings.read",
    "/api/v1/risk/sites/{site_id}": "findings.read",
    "/api/v1/vulnerabilities": "findings.read",
    "/api/v1/vulnerabilities/advisories/{advisory_id}": "findings.read",
    "/api/v1/vulnerabilities/coverage": "findings.read",
    "/api/v1/vulnerabilities/evaluation-obligations": "findings.read",
    "/api/v1/decisions/findings": "decisions.read",
    "/api/v1/critical-exposures": "decisions.read",
    "/api/v1/critical-exposures/{finding_id}": "decisions.read",
    "/api/v1/critical-exposures/{finding_id}/evaluation-packet": "advisor.query",
    "/api/v1/decisions/findings/{finding_id}": "decisions.read",
    "/api/v1/decisions/findings/{finding_id}/history": "decisions.read",
    "/api/v1/finding-work-items": "work.read",
    "/api/v1/findings/{finding_id}/work-item": "work.read",
    "/api/v1/findings/{finding_id}/work-item/events": "work.read",
    "/api/v1/asset-importance": "importance.read",
    "/api/v1/sites/{site_id}/assets/{asset_id:path}/importance": "importance.read",
    "/api/v1/sites/{site_id}/assets/{asset_id:path}/importance/history": "importance.read",
    "/api/v1/admin/external-scopes": "scope.read",
    "/api/v1/admin/sites/{site_id}/external-scopes/{scope_id}/history": "scope.read",
    "/api/v1/admin/sites/{site_id}/service-exposure": "exposure.read",
    "/api/v1/verification/unverified-work": "verification.read",
    "/api/v1/findings/{finding_id}/verification": "verification.read",
    "/api/v1/findings/{finding_id}/verification/history": "verification.read",
    "/api/v1/metrics/catalog": "metrics.read",
    "/api/v1/metrics/{metric_id}": "metrics.read",
    "/api/v1/sites/{site_id}/asset-duplicates": "inventory.read",
    "/api/v1/sites/{site_id}/asset-duplicates/events": "inventory.read",
    "/api/v1/sites/{site_id}/asset-duplicates/merges": "inventory.read",
    "/api/v1/sites/{site_id}/asset-duplicates/merges/{merge_id}": "findings.read,inventory.read",
    "/api/v1/sites/{site_id}/asset-duplicates/{candidate_id}/preview": "findings.read,inventory.read",
    "/api/v1/sites/{site_id}/remediation-notifications/settings": "work.read",
    "/api/v1/sites/{site_id}/remediation-notifications/events": "work.read",
    "/api/v1/sites/{site_id}/remediation-notifications/deliveries": "work.read",
    # Asset ownership: reads need inventory.read; naming candidates also needs ownership.manage on the same site.
    "/api/v1/sites/{site_id}/asset-owners": "inventory.read",
    "/api/v1/sites/{site_id}/asset-owners/asset": "inventory.read",
    "/api/v1/sites/{site_id}/asset-owners/history": "inventory.read",
    "/api/v1/sites/{site_id}/asset-owners/candidates": "inventory.read,ownership.manage",
    # EXPERIMENTAL source retirement: only an administrator holds ingestion.manage, so any other session sees no site.
    "/api/v1/sites/{site_id}/source-retirements": "ingestion.manage",
    # Both permissions on the site, through the router's site-read helper (see ``site_read_helper``).
    "/api/v1/sites/{site_id}/web-monitoring/watches": "exposure.read,scope.read",
    "/api/v1/sites/{site_id}/web-monitoring/watches/{watch_id}": "exposure.read,scope.read",
    # EXPERIMENTAL router connectors: the provider catalogue needs inventory.read on some site; connector reads need it
    # on the site itself, through the router's site-read helper.
    "/api/v1/router-connectors/providers": "inventory.read",
    "/api/v1/sites/{site_id}/router-connectors": "inventory.read",
    "/api/v1/sites/{site_id}/router-connectors/{connector_id}": "inventory.read",
}

# Every answer on an ownership path is no-store from request entry, including the 405 and 307 given before the gate.
OWNERSHIP_READS = {path for path in SITE_SCOPED if "/asset-owners" in path}
# Source retirement paths are likewise marked no-store at request entry, before routing.
SOURCE_RETIREMENT_READS = {path for path in SITE_SCOPED if "/source-retirements" in path}

# Reviewed suppression: each read enters suppression_review_api._read_store once, which refuses a site the session
# cannot read (findings.read) and, for the preview, a readable site without findings.suppress, before the store is
# built; the store then proves the session in its own transaction. Every answer on these paths is no-store from
# request entry. The proof is ReadMappingTests.test_suppression_review_reads_enter_their_site_gate_first.
_SUPPRESSION_BASE = "/api/v1/sites/{site_id}/suppression-reviews"
SUPPRESSION_READS = {
    _SUPPRESSION_BASE: "findings.read",
    _SUPPRESSION_BASE + "/finding": "findings.read",
    _SUPPRESSION_BASE + "/preview": "findings.read,findings.suppress",
    _SUPPRESSION_BASE + "/{review_id}": "findings.read",
    _SUPPRESSION_BASE + "/{review_id}/history": "findings.read",
}

# Reads under the web monitoring prefix. The application's route-wide middleware sends no-store on
# every response there, early 405 and 307 answers included, as the ownership and suppression review
# paths above do; every other read keeps no caching header on those answers.
ROUTE_WIDE_NO_STORE = {
    "/api/v1/sites/{site_id}/web-monitoring/watches",
    "/api/v1/sites/{site_id}/web-monitoring/watches/{watch_id}",
}

ADMINISTRATOR = {
    "/api/v1/admin/agent-enrollments": "identity.manage",
    "/api/v1/admin/agent-enrollments/{enrollment_id}": "identity.manage",
    "/api/v1/admin/agent-identity/audit": "identity.manage",
    "/api/v1/admin/agents": "identity.manage",
    "/api/v1/admin/sensor-enrollments": "identity.manage",
    "/api/v1/admin/sensor-enrollments/{enrollment_id}": "identity.manage",
    "/api/v1/admin/sensor-identity/audit": "identity.manage",
    "/api/v1/admin/sensors": "identity.manage",
    "/api/v1/admin/policies": "policies.manage",
    "/api/v1/admin/policy-assignments": "policies.manage",
    "/api/v1/sites/{site_id}/remediation-notifications/recipients": "policies.manage",
    "/api/v1/sites/{site_id}/remediation-notifications/audit": "audit.read",
}

HELD = {
    "/api/v1/admin/ingestion/compatibility-status",
    "/api/v1/temporal/metrics",
    "/api/v1/temporal/signals",
    "/api/v1/temporal/expectations",
    "/api/v1/temporal/deviation-assessments",
    "/api/v1/vulnerabilities/catalog/status",
    "/api/v1/kev",
    "/api/v1/kev/status",
    "/api/v1/kev/summary",
    "/api/v1/kev/assets/{asset_id}",
    "/api/v1/kev/{cve_id}",
    "/api/v1/admin/advisory-feeds",
    "/api/v1/admin/advisory-feeds/{source_id}",
    "/api/v1/admin/advisory-feed-runs",
    "/api/v1/admin/advisory-feed-runs/{run_id}",
    "/api/v1/admin/advisory-feed-runs/{run_id}/preview",
    "/api/v1/admin/advisory-catalogs",
    "/api/v1/classifications",
    "/api/v1/classifications/summary",
    "/api/v1/classifications/catalog/status",
    "/api/v1/classifications/assets/{asset_id}",
    "/api/v1/classifications/assets/{asset_id}/evidence",
    "/api/v1/findings/rules",
    "/api/v1/decisions/rules",
    "/api/v1/verification/rules",
    "/api/v1/hub/sites/summary",
    "/api/v1/ai/status",
}

# Reads that delegate to a site-scoped read above, passing the request on.
DELEGATING = {
    "/api/v1/components/assets/{asset_id}": "/api/v1/components",
    "/api/v1/vulnerabilities/assets/{asset_id}": "/api/v1/vulnerabilities",
}

# Reads whose permission depends on the entity the request names (EXPERIMENTAL scoped value completion). The read
# checks its fixed allowlist, then enters operator_read_sites with that entity's permission and counts only in the
# sites the gate yields. EntityScopedReadTests proves the gate, the permission of each entity and the refusals.
ENTITY_SCOPED = {
    "/api/v1/scoped-query-values": {"findings": "findings.read", "inventory": "inventory.read"},
}
# A field of each entity, so a request passes the allowlist and reaches the gate.
ENTITY_SAMPLE_FIELD = {"findings": "severity", "inventory": "os"}

# Public legacy dashboard metadata, kept public by the owner's decision.
PUBLIC_LEGACY = {"/api/v1/releases/agent"}

# Its response at 1797c80 with the default configuration, field for field.
RELEASE_METADATA = {
    "server_version": "0.1.0",
    "expected_agent_version": "0.1.0",
    "channel": "local",
    "update_available": False,
    "update_execution": "disabled",
    "message": "Agent release metadata placeholder only; no download or update execution is performed.",
}

EXEMPT = {
    # Public.
    "/", "/health", "/ready", "/ui", "/docs", "/docs/oauth2-redirect", "/redoc", "/openapi.json",
    # Collector machine credential, not an operator read.
    "/api/v1/collectors/policy",
    # Operator sign-in and administration (checkpoint 1), protected by their own handlers.
    "/api/v1/auth/advisor-configuration", "/api/v1/auth/login-challenge", "/api/v1/auth/session", "/api/v1/auth/sessions",
    "/api/v1/admin/operators", "/api/v1/admin/operators/{operator_id}", "/api/v1/admin/operator-audit",
    # My Work: every handler requires one operator session (my_work_api._actor_read) and the store proves the
    # session and site grants in its own transaction; no-store is applied from request entry.
    "/api/v1/my-work", "/api/v1/my-work/summary", "/api/v1/sites/{site_id}/work-assignments",
    "/api/v1/sites/{site_id}/work-assignments/candidates",
    "/api/v1/sites/{site_id}/work-assignments/{work_item_id}/history",
}

SAMPLE_PATH = {
    "finding_id": "fnd_" + "a" * 32,
    "asset_id": "asset-1",
    "site_id": "site-a",
    "advisory_id": "adv_" + "1" * 32,
    "scope_id": "scp_" + "b" * 32,
    "metric_id": "remediation.mean-time",
    "cve_id": "CVE-2099-10001",
    "source_id": "fixture-feed",
    "run_id": "afrun_" + "e" * 32,
    "candidate_id": "adc_" + "a" * 32,
    "merge_id": "adm_" + "b" * 32,
    "review_id": "srv_" + "b" * 32,
    "watch_id": "wmw_" + "0123456789abcdef" * 2,
    "connector_id": "rtc_" + "0123456789abcdef" * 2,
}

SAMPLE_QUERY = {
    "metric_key": "site.assets.new.count",
    "site_id": "site-a",
    "asset_id": "asset-1",
    "start": "2026-08-01T00:00:00Z",
    "end": "2026-08-31T00:00:00Z",
    "target_start": "2026-08-31T00:00:00Z",
    "granularity": "daily",
    "protocol": "tcp",
    "port": "443",
    "source_id": "fixture-feed",
    "blinded": "true",
    "survivor_asset_id": "asset-1",
    "finding_id": "fnd_" + "a" * 32,
}

# Enrollment identifiers differ by kind.
ENROLLMENT_ID = {"agent-enrollments": "aenr_" + "c" * 32, "sensor-enrollments": "senr_" + "c" * 32}


def get_routes() -> dict[str, APIRoute]:
    """Every GET route, including the documentation routes the framework adds."""

    return {route.path: route for route in main.app.routes if "GET" in (getattr(route, "methods", None) or ())}


def sample(path: str, name: str) -> str:
    if name == "enrollment_id":
        return ENROLLMENT_ID[path.split("/")[4]]
    return SAMPLE_PATH[name]


# Reads that require a query value only after authorization (so an unauthorized
# caller is refused before validation): their sample names it explicitly.
AUTHORIZED_REQUIRED_QUERY = {
    "/api/v1/hub/sensors": ("site_id",),
    "/api/v1/vulnerabilities/coverage": ("site_id",),
    "/api/v1/vulnerabilities/evaluation-obligations": ("site_id",),
}


def url(route: APIRoute) -> str:
    path = re.sub(r"\{(\w+)(?::path)?\}", lambda match: sample(route.path, match.group(1)), route.path)
    required = AUTHORIZED_REQUIRED_QUERY.get(route.path, ())
    query = [f"{param.alias}={SAMPLE_QUERY[param.alias]}" for param in route.dependant.query_params
             if param.field_info.is_required() or param.alias in required]
    return path + ("?" + "&".join(query) if query else "")


def _source_tree(function):
    return ast.parse(textwrap.dedent(inspect.getsource(function)))


def _captured(function, name: str):
    bindings = inspect.getclosurevars(function)
    return bindings.nonlocals.get(name, bindings.globals.get(name))


def _is_name(node, name: str) -> bool:
    return isinstance(node, ast.Name) and node.id == name


def _permission(function, expression) -> str:
    value = (expression.value if isinstance(expression, ast.Constant) else
             _captured(function, expression.id) if isinstance(expression, ast.Name) else None)
    assert isinstance(value, str) and value, "read permission is not a resolved string"
    return value


def _takes_request(function) -> bool:
    if not inspect.isfunction(function):
        return False
    parameters = list(inspect.signature(function).parameters)
    return bool(parameters) and parameters[0] == "request"


def _wrapped_protection(endpoint) -> tuple[str, str | None]:
    # The B/D routers factor their authorization into dedicated helpers. Inspect
    # the actual call, resolved globals/closures and helper gate, not the route map.
    # A same-named helper that does not take the request (My Work's store wrapper
    # _read(context, operation)) is not an authorization helper; a name alone never decides.
    calls = [node for node in ast.walk(_source_tree(endpoint))
             if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
             and node.func.id in {"_read", "site_read", "admin_read"}
             and _takes_request(_captured(endpoint, node.func.id))]
    if not calls:
        return "none", None
    assert len(calls) == 1, "ambiguous read helper"
    call = calls[0]
    assert len(call.args) >= 3 and _is_name(call.args[0], "request")
    helper = _captured(endpoint, call.func.id)
    assert inspect.isfunction(helper), "read helper is not the resolved function"
    tree = _source_tree(helper)
    gates = [(node, item) for node in ast.walk(tree) if isinstance(node, ast.With)
             for item in node.items if isinstance(item.context_expr, ast.Call)
             and isinstance(item.context_expr.func, ast.Name)
             and item.context_expr.func.id in {"operator_read_sites", "operator_admin_read"}]
    assert len(gates) == 1, "read helper must enter exactly one authorization gate"
    block, item = gates[0]
    gate = item.context_expr
    assert len(gate.args) == 2 and _is_name(gate.args[0], "request")
    if gate.func.id == "operator_admin_read":
        assert _captured(helper, gate.func.id) is operator_admin_read
        assert call.func.id == "admin_read" and _is_name(gate.args[1], "permission")
        return "administrator", _permission(endpoint, call.args[1])

    assert _captured(helper, gate.func.id) is operator_read_sites
    assert _is_name(call.args[1], "site_id") and _is_name(item.optional_vars, "sites")
    # Site permissions must reject an invisible site, not merely enter the gate.
    invisible = ast.parse("not site_visible(sites, site_id)", mode="eval").body
    assert _captured(helper, "site_visible") is site_visible
    assert any(isinstance(statement, ast.If) and ast.dump(statement.test) == ast.dump(invisible)
               and any(isinstance(refusal, ast.Raise) for refusal in statement.body)
               for statement in block.body), "read helper must refuse invisible sites"
    if call.func.id == "_read":
        assert _is_name(gate.args[1], "permission")
        assert any(isinstance(node, ast.For) and _is_name(node.target, "permission")
                   and _is_name(node.iter, "permissions") and block in node.body
                   for node in ast.walk(tree)), "every requested permission must pass the gate"
        assert isinstance(call.args[2], ast.Tuple) and call.args[2].elts
        permissions = {_permission(endpoint, expression) for expression in call.args[2].elts}
    else:
        assert call.func.id == "site_read"
        permissions = {_permission(helper, gate.args[1])}
    return "site", ",".join(sorted(permissions))


def _resolved_permission(function, expression) -> str:
    # A literal, a captured name, or an attribute of a captured module, read from the running code; never guessed.
    if isinstance(expression, ast.Attribute) and isinstance(expression.value, ast.Name):
        owner = _captured(function, expression.value.id)
        assert inspect.ismodule(owner), "read permission owner is not a resolved module"
        value = getattr(owner, expression.attr, None)
        assert isinstance(value, str) and value, "read permission is not a resolved string"
        return value
    return _permission(function, expression)


def _refuses_invisible(function, statement, sites: str) -> bool:
    # The statement refuses a site outside `sites` before anything else runs: inline, or through a resolved helper
    # whose only statement is that refusal.
    def refusal(owner, node, granted: str, site: str) -> bool:
        return (isinstance(node, ast.If) and ast.unparse(node.test) == f"not site_visible({granted}, {site})"
                and _captured(owner, "site_visible") is site_visible and not node.orelse
                and len(node.body) == 1 and isinstance(node.body[0], ast.Raise))

    if refusal(function, statement, sites, "site_id"):
        return True
    call = statement.value if isinstance(statement, ast.Expr) else None
    if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and not call.keywords
            and [ast.unparse(argument) for argument in call.args] == [sites, "site_id"]):
        return False
    helper = _captured(function, call.func.id)
    if not inspect.isfunction(helper) or len(inspect.signature(helper).parameters) != 2:
        return False
    granted, site = inspect.signature(helper).parameters
    body = _source_tree(helper).body[0].body
    return len(body) == 1 and refusal(helper, body[0], granted, site)


def _direct_protection(endpoint) -> tuple[str, str] | None:
    # Reads that enter operator_read_sites themselves, with a permission held in a module constant. Every gate binds
    # the visible sites and refuses an invisible site first; gates nest, and every answer comes from the innermost.
    tree = _source_tree(endpoint)
    gates = [(node, item) for node in ast.walk(tree) if isinstance(node, ast.With) for item in node.items
             if isinstance(item.context_expr, ast.Call) and _is_name(item.context_expr.func, "operator_read_sites")]
    if not gates:
        return None
    assert _captured(endpoint, "operator_read_sites") is operator_read_sites
    permissions: set[str] = set()
    inner = None
    for block, item in gates:  # ast.walk is breadth-first: the outer gate comes first.
        gate = item.context_expr
        assert len(block.items) == 1 and len(gate.args) == 2 and not gate.keywords and _is_name(gate.args[0], "request")
        assert isinstance(item.optional_vars, ast.Name), "the gate must bind the visible sites"
        assert block.body and _refuses_invisible(endpoint, block.body[0], item.optional_vars.id), \
            "each gate must refuse an invisible site before anything else"
        assert inner is None or any(statement is block for statement in inner.body), "gates must nest"
        permissions.add(_resolved_permission(endpoint, gate.args[1]))
        inner = block
    function = tree.body[0]
    statements = [statement for statement in function.body
                  if not (isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant))]
    assert len(statements) == 1 and statements[0] is gates[0][0], "the endpoint does nothing outside its read gate"
    returns = [node for node in ast.walk(tree) if isinstance(node, ast.Return)]
    assert returns and all(any(node is statement for statement in inner.body) for node in returns), \
        "every answer comes from inside the innermost gate"
    return "site", ",".join(sorted(permissions))


def protection(route: APIRoute) -> tuple[str, str | None]:
    source = inspect.getsource(route.endpoint)
    if "operator_read_held(" in source:
        return "held", None
    for kind, gate in (("site", "operator_read_sites"), ("administrator", "operator_admin_read")):
        found = re.findall(gate + r'\(request, "([^"]+)"\)', source)
        if found:
            return kind, ",".join(sorted(set(found)))
    permissions = site_read_helper(route.endpoint)
    if permissions is not None:
        return "site", permissions
    return _direct_protection(route.endpoint) or _wrapped_protection(route.endpoint)


# Direct gates the analysis must refuse: each differs from an accepted read in one way. Never mounted.
def _refuses_too_late(request, site_id):
    with operator_read_sites(request, "inventory.read") as sites:
        answer = {"sites": sites}
        if not site_visible(sites, site_id):
            raise OperatorAccessError(404, None, "site not found")
        return answer


def _never_refuses(request, site_id):
    with operator_read_sites(request, "inventory.read") as sites:
        return {"site_id": site_id, "sites": sites}


def _unresolved_permission(request, site_id, permission):
    with operator_read_sites(request, permission) as sites:
        if not site_visible(sites, site_id):
            raise OperatorAccessError(404, None, "site not found")
        return {}


def _answers_outside_the_gate(request, site_id):
    with operator_read_sites(request, "inventory.read") as sites:
        if not site_visible(sites, site_id):
            raise OperatorAccessError(404, None, "site not found")
    return {}


def _constant_gate(request, site_id):
    with operator_read_sites(request, re.__name__) as sites:
        if not site_visible(sites, site_id):
            raise OperatorAccessError(404, None, "site not found")
        return {}


def _definition(target: Callable[..., Any]) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    """The parsed definition of ``target``, or None when its source is not one function."""

    try:
        tree = ast.parse(textwrap.dedent(inspect.getsource(target)))
    except (OSError, TypeError, SyntaxError):
        return None
    if len(tree.body) != 1 or not isinstance(tree.body[0], (ast.FunctionDef, ast.AsyncFunctionDef)):
        return None
    return tree.body[0]


def _names(nodes: list[ast.expr]) -> list[str | None]:
    return [node.id if isinstance(node, ast.Name) else None for node in nodes]


def _plain_call(node: ast.AST | None, name: str) -> ast.Call | None:
    """``node`` when it is a call of the bare name ``name`` with positional arguments only."""

    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == name and not node.keywords:
        return node
    return None


def _helper_permission(node: ast.expr, scope: dict[str, Any]) -> str | None:
    """A literal permission, or an element of a tuple constant resolved in the helper's own module."""

    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if (isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name)
            and isinstance(node.slice, ast.Constant) and type(node.slice.value) is int):
        constant = scope.get(node.value.id)
        if isinstance(constant, tuple) and 0 <= node.slice.value < len(constant):
            value = constant[node.slice.value]
            return value if isinstance(value, str) else None
    return None


def site_read_helper(endpoint: Callable[..., Any]) -> str | None:
    """The sorted permissions a site-read helper enforces for ``endpoint``, or None.

    Recognized only when all of these hold, read from the actual functions and constants:

    * the endpoint's first statement is ``if not <helper>(request, site_id): raise ...``;
    * ``<helper>`` is the module function the endpoint resolves at run time;
    * the helper's module binds the real ``operator_read_sites`` and ``site_visible``;
    * the helper only opens nested ``operator_read_sites(request, <permission>)`` gates, one
      distinct permission each, and returns the ``and`` of ``site_visible(<gate>, site_id)``
      over every gate it opened, each answer used exactly once.

    A helper that drops or ``or``-combines a gate's answer, repeats a permission, uses a
    stand-in gate, or is called after other work is not recognized, so the read is "none".
    """

    definition = _definition(endpoint)
    if definition is None or not definition.body:
        return None
    first = definition.body[0]
    if not (isinstance(first, ast.If) and not first.orelse and len(first.body) == 1
            and isinstance(first.body[0], ast.Raise) and isinstance(first.test, ast.UnaryOp)
            and isinstance(first.test.op, ast.Not) and isinstance(first.test.operand, ast.Call)
            and isinstance(first.test.operand.func, ast.Name)):
        return None
    name = first.test.operand.func.id
    call = _plain_call(first.test.operand, name)
    if call is None or _names(call.args) != ["request", "site_id"]:
        return None
    helper = getattr(endpoint, "__globals__", {}).get(name)
    if not inspect.isfunction(helper):
        return None
    scope = helper.__globals__
    if (scope.get("operator_read_sites") is not operator_access_api.operator_read_sites
            or scope.get("site_visible") is not operator_access_api.site_visible):
        return None
    body = _definition(helper)
    if body is None or [argument.arg for argument in body.args.args] != ["request", "site_id"]:
        return None
    statements = list(body.body)
    if statements and isinstance(statements[0], ast.Expr) and isinstance(statements[0].value, ast.Constant):
        statements = statements[1:]  # The docstring.
    opened: dict[str, str] = {}
    while len(statements) == 1 and isinstance(statements[0], ast.With) and len(statements[0].items) == 1:
        item = statements[0].items[0]
        gate = _plain_call(item.context_expr, "operator_read_sites")
        if (gate is None or len(gate.args) != 2 or _names(gate.args[:1]) != ["request"]
                or not isinstance(item.optional_vars, ast.Name) or item.optional_vars.id in opened):
            return None
        permission = _helper_permission(gate.args[1], scope)
        if permission is None or permission in opened.values():
            return None
        opened[item.optional_vars.id] = permission
        statements = statements[0].body
    if not opened or len(statements) != 1 or not isinstance(statements[0], ast.Return):
        return None
    answer = statements[0].value
    checks = answer.values if isinstance(answer, ast.BoolOp) and isinstance(answer.op, ast.And) else [answer]
    used: list[str] = []
    for check in checks:
        visible = _plain_call(check, "site_visible")
        if visible is None or len(visible.args) != 2 or _names(visible.args)[1] != "site_id":
            return None
        gate_name = _names(visible.args)[0]
        if gate_name is None:
            return None
        used.append(gate_name)
    if sorted(used) != sorted(opened):
        return None
    return ",".join(sorted(opened.values()))


# Classifier fixtures, never called. ``_gated_endpoint`` with ``_both_permissions`` has the
# reviewed shape; each other fixture differs from it in one way the classifier must refuse.
def _both_permissions(request: Any, site_id: str) -> bool:
    with operator_read_sites(request, READ_PERMISSIONS[0]) as first:
        with operator_read_sites(request, READ_PERMISSIONS[1]) as second:
            return site_visible(first, site_id) and site_visible(second, site_id)


def _one_permission(request: Any, site_id: str) -> bool:
    with operator_read_sites(request, READ_PERMISSIONS[0]) as first:
        return site_visible(first, site_id)


def _drops_an_answer(request: Any, site_id: str) -> bool:
    with operator_read_sites(request, READ_PERMISSIONS[0]) as first:
        with operator_read_sites(request, READ_PERMISSIONS[1]) as second:
            return site_visible(first, site_id)


def _either_answer(request: Any, site_id: str) -> bool:
    with operator_read_sites(request, READ_PERMISSIONS[0]) as first:
        with operator_read_sites(request, READ_PERMISSIONS[1]) as second:
            return site_visible(first, site_id) or site_visible(second, site_id)


def _repeated_permission(request: Any, site_id: str) -> bool:
    with operator_read_sites(request, READ_PERMISSIONS[0]) as first:
        with operator_read_sites(request, READ_PERMISSIONS[0]) as second:
            return site_visible(first, site_id) and site_visible(second, site_id)


_helper = _both_permissions


def _gated_endpoint(site_id: str, request: Any) -> None:
    if not _helper(request, site_id):
        raise LookupError("site not found")


def _late_gate_endpoint(site_id: str, request: Any) -> None:
    request.app.state.touched = True  # Work done before the gate.
    if not _helper(request, site_id):
        raise LookupError("site not found")


def _unenforced_endpoint(site_id: str, request: Any) -> None:
    if not _helper(request, site_id):
        return None


def _rebound(function: Callable[..., Any], **names: Any) -> Callable[..., Any]:
    """``function`` with its module names overridden; the source and closure are unchanged."""

    return types.FunctionType(function.__code__, {**function.__globals__, **names}, function.__name__,
                              function.__defaults__, function.__closure__)


class ReadMappingTests(unittest.TestCase):
    def test_every_read_route_has_exactly_one_accepted_kind(self) -> None:
        kinds = (set(SITE_SCOPED), set(ADMINISTRATOR), HELD, set(DELEGATING), PUBLIC_LEGACY, EXEMPT,
                 set(SUPPRESSION_READS))
        for index, kind in enumerate(kinds):
            for other in kinds[index + 1:]:
                self.assertFalse(kind & other)
        for kind in kinds:
            self.assertFalse(kind & set(ENTITY_SCOPED))
        self.assertEqual(set(get_routes()), set().union(*kinds, ENTITY_SCOPED))

    def test_each_read_uses_its_accepted_gate_and_permission(self) -> None:
        routes = get_routes()
        for path, permission in SITE_SCOPED.items():
            with self.subTest(path=path):
                self.assertEqual(protection(routes[path]), ("site", permission))
        for path, permission in ADMINISTRATOR.items():
            with self.subTest(path=path):
                self.assertEqual(protection(routes[path]), ("administrator", permission))
        for path in HELD:
            with self.subTest(path=path):
                self.assertEqual(protection(routes[path]), ("held", None))
        for path, target in DELEGATING.items():
            with self.subTest(path=path):
                source = inspect.getsource(routes[path].endpoint)
                self.assertIn(routes[target].endpoint.__name__ + "(", source)
                self.assertIn("request=request", source)
        for path in EXEMPT | PUBLIC_LEGACY:
            with self.subTest(path=path):
                self.assertEqual(protection(routes[path])[0], "none")

    def test_ownership_reads_are_classified_from_their_actual_gates(self) -> None:
        from app import asset_owner_contracts

        routes = get_routes()
        self.assertEqual((asset_owner_contracts.READ_PERMISSION, asset_owner_contracts.MANAGE_PERMISSION),
                         ("inventory.read", "ownership.manage"))
        self.assertEqual(len(OWNERSHIP_READS), 4)
        self.assertFalse(OWNERSHIP_READS & EXEMPT, "no ownership read is exempt")
        for path in sorted(OWNERSHIP_READS):
            with self.subTest(path=path):
                endpoint = routes[path].endpoint
                self.assertNotRegex(inspect.getsource(endpoint), r'operator_read_sites\(request, "')
                self.assertEqual(_direct_protection(endpoint), ("site", SITE_SCOPED[path]))
                self.assertEqual(_wrapped_protection(endpoint), ("none", None), "the store wrapper is not a gate")
        self.assertEqual(_direct_protection(_constant_gate), ("site", "re"), "a module attribute resolves to its value")
        for unsafe in (_refuses_too_late, _never_refuses, _unresolved_permission, _answers_outside_the_gate):
            with self.subTest(unsafe=unsafe.__name__), self.assertRaises(AssertionError):
                _direct_protection(unsafe)

    def test_suppression_review_reads_enter_their_site_gate_first(self) -> None:
        from app import suppression_review_api as api
        from app import suppression_review_contracts as contracts

        routes = get_routes()
        self.assertEqual(len(SUPPRESSION_READS), 5)
        self.assertEqual({path for path in routes if "/suppression-reviews" in path}, set(SUPPRESSION_READS))
        self.assertEqual((contracts.READ_PERMISSION, contracts.WRITE_PERMISSION),
                         ("findings.read", "findings.suppress"))
        gate = api._read_store
        self.assertEqual(inspect.signature(gate).parameters["permission"].default, contracts.READ_PERMISSION)
        body = [statement for statement in _source_tree(gate).body[0].body
                if not (isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant))]
        self.assertEqual([type(statement) for statement in body], [ast.With, ast.If, ast.Return])
        self.assertEqual(ast.unparse(body[1].test), "permission != c.READ_PERMISSION")
        self.assertEqual(len(body[1].body), 1)
        # Both gates bind the visible sites and refuse an invisible site before anything else; the store is built only
        # after both, and the second gate's permission is the caller's.
        for block, expected in ((body[0], "c.READ_PERMISSION"), (body[1].body[0], "permission")):
            self.assertIsInstance(block, ast.With)
            self.assertEqual(len(block.items), 1)
            item = block.items[0]
            self.assertTrue(_is_name(item.context_expr.func, "operator_read_sites"))
            self.assertEqual([ast.unparse(argument) for argument in item.context_expr.args], ["request", expected])
            self.assertFalse(item.context_expr.keywords)
            self.assertIsInstance(item.optional_vars, ast.Name)
            self.assertEqual(len(block.body), 1)
            self.assertTrue(_refuses_invisible(gate, block.body[0], item.optional_vars.id))
        self.assertIs(_captured(gate, "operator_read_sites"), operator_read_sites)
        self.assertEqual(_resolved_permission(gate, body[0].items[0].context_expr.args[1]), "findings.read")
        for path, permissions in sorted(SUPPRESSION_READS.items()):
            with self.subTest(path=path):
                endpoint = routes[path].endpoint
                self.assertEqual(protection(routes[path]), ("none", None), "not mistaken for another accepted gate")
                self.assertIs(_captured(endpoint, "_read_store"), gate)
                # The endpoint is one answer taken from the store the gate returned.
                statements = _source_tree(endpoint).body[0].body
                self.assertEqual(len(statements), 1)
                self.assertIsInstance(statements[0], ast.Return)
                answer = statements[0].value
                self.assertIsInstance(answer, ast.Call)
                self.assertIsInstance(answer.func, ast.Attribute)
                entry = answer.func.value
                self.assertIsInstance(entry, ast.Call)
                self.assertTrue(_is_name(entry.func, "_read_store"))
                self.assertEqual([ast.unparse(argument) for argument in entry.args[:2]], ["request", "site_id"])
                self.assertFalse(entry.keywords)
                self.assertEqual(sum(isinstance(node, ast.Call) and _is_name(node.func, "_read_store")
                                     for node in ast.walk(statements[0])), 1)
                granted = {contracts.READ_PERMISSION} | {_resolved_permission(endpoint, argument)
                                                         for argument in entry.args[2:]}
                self.assertEqual(",".join(sorted(granted)), permissions)

    def test_my_work_reads_are_exempt_only_because_they_enter_the_operator_session_gate(self) -> None:
        from app import my_work_api

        routes = get_routes()
        paths = {path for path in EXEMPT if path.startswith("/api/v1/my-work") or "/work-assignments" in path}
        self.assertEqual(len(paths), 5)
        gate = _source_tree(my_work_api._actor_read)
        self.assertTrue(any(isinstance(node, ast.Call) and ast.unparse(node) == "access._protected_read(request)"
                            for node in ast.walk(gate)), "the My Work read gate refuses anything but a protected read")
        for path in paths:
            with self.subTest(path=path):
                endpoint = routes[path].endpoint
                self.assertIs(_captured(endpoint, "_actor_read"), my_work_api._actor_read)
                entered = [node for node in ast.walk(_source_tree(endpoint)) if isinstance(node, ast.With)
                           for item in node.items if isinstance(item.context_expr, ast.Call)
                           and _is_name(item.context_expr.func, "_actor_read")
                           and _is_name(item.context_expr.args[0], "request")]
                self.assertEqual(len(entered), 1, "every My Work read enters the session gate exactly once")
                self.assertFalse(_takes_request(_captured(endpoint, "_read")))

    def test_helper_gated_reads_are_credited_from_the_actual_helper_and_constants(self) -> None:
        self.assertEqual(READ_PERMISSIONS, ("exposure.read", "scope.read"))
        routes = get_routes()
        for path in sorted(ROUTE_WIDE_NO_STORE):
            with self.subTest(path=path):
                endpoint = routes[path].endpoint
                # No literal gate in the endpoint: the read is credited only through its helper.
                self.assertNotIn("operator_read_sites(", inspect.getsource(endpoint))
                self.assertEqual(site_read_helper(endpoint), "exposure.read,scope.read")
                helper = endpoint.__globals__["_visible"]
                self.assertIs(helper.__globals__["READ_PERMISSIONS"], READ_PERMISSIONS)
                # The permissions come from the helper's own constant, not from the path.
                changed = _rebound(helper, READ_PERMISSIONS=("exposure.read", "inventory.read"))
                self.assertEqual(site_read_helper(_rebound(endpoint, _visible=changed)),
                                 "exposure.read,inventory.read")
                repeated = _rebound(helper, READ_PERMISSIONS=("exposure.read", "exposure.read"))
                self.assertIsNone(site_read_helper(_rebound(endpoint, _visible=repeated)))
                stand_in = _rebound(helper, operator_read_sites=lambda *_: None)
                self.assertIsNone(site_read_helper(_rebound(endpoint, _visible=stand_in)))
                always = _rebound(helper, site_visible=lambda *_: True)
                self.assertIsNone(site_read_helper(_rebound(endpoint, _visible=always)))

    def test_site_read_helper_refuses_every_weaker_shape(self) -> None:
        self.assertEqual(site_read_helper(_gated_endpoint), "exposure.read,scope.read")
        expected = {_one_permission: "exposure.read", _drops_an_answer: None, _either_answer: None,
                    _repeated_permission: None}
        for helper, permissions in expected.items():
            with self.subTest(helper=helper.__name__):
                self.assertEqual(site_read_helper(_rebound(_gated_endpoint, _helper=helper)), permissions)
        for endpoint in (_late_gate_endpoint, _unenforced_endpoint):
            with self.subTest(endpoint=endpoint.__name__):
                self.assertIsNone(site_read_helper(endpoint))
        # A route mapped to both permissions is refused when its helper checks only one.
        route = types.SimpleNamespace(endpoint=_rebound(_gated_endpoint, _helper=_one_permission))
        self.assertEqual(protection(route), ("site", "exposure.read"))

    def test_no_read_accepts_the_administrative_token(self) -> None:
        # The automation allowlist is empty: no read declares the token header.
        for path, route in get_routes().items():
            if not isinstance(route, APIRoute):
                continue  # The framework's documentation routes take no parameters.
            with self.subTest(path=path):
                headers = {param.alias.lower() for param in route.dependant.header_params}
                self.assertNotIn(ADMIN_TOKEN_HEADER.lower(), headers)
                self.assertNotIn("admin_token", inspect.signature(route.endpoint).parameters)


class ReadRefusalTests(unittest.TestCase):
    """Refusals that happen before any store is read, through the real HTTP stack."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = cls.enterClassContext(LiveServer(main.app))
        cls.routes = get_routes()
        cls.protected = sorted(set(SITE_SCOPED) | set(ADMINISTRATOR) | HELD | set(DELEGATING) | set(SUPPRESSION_READS))

    def get(self, path: str, *, session: bool, token: str | None = None) -> tuple[int, object]:
        return self.server.request("GET", url(self.routes[path]), session=session, token=token)

    def test_every_protected_read_requires_a_session_and_refuses_the_token(self) -> None:
        refusals = (
            ({"session": False}, 401, "authentication_required"),
            ({"session": False, "token": TOKEN}, 401, "authentication_required"),
            ({"session": True, "token": TOKEN}, 400, "ambiguous_principal"),
        )
        with operator_session(), patch.dict("os.environ", {"OPENASSETWATCH_ADMIN_TOKEN": TOKEN}):
            for path in self.protected:
                for arguments, status, code in refusals:
                    with self.subTest(path=path, code=code, token="token" in arguments):
                        response_status, body = self.get(path, **arguments)
                        self.assertEqual((response_status, body.get("code")), (status, code))

    def test_held_reads_refuse_every_session(self) -> None:
        for administrator, sites in ((True, None), (False, {"site-a": "admin"})):
            with operator_session(administrator=administrator, sites=sites):
                for path in sorted(HELD):
                    with self.subTest(path=path, administrator=administrator):
                        status, body = self.get(path, session=True)
                        self.assertEqual((status, body), (403, {"detail": "this action is not allowed",
                                                                "code": "permission_denied"}))

    def test_administrator_reads_refuse_a_site_operator(self) -> None:
        with operator_session(administrator=False, sites={"site-a": "admin"}):
            for path in sorted(ADMINISTRATOR):
                with self.subTest(path=path):
                    status, body = self.get(path, session=True)
                    self.assertEqual((status, body.get("code")), (403, "permission_denied"))


class ImplicitMethodAndAliasTests(unittest.TestCase):
    """Protected reads are reachable only as declared: no implicit method or path alias serves data."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = cls.enterClassContext(LiveServer(main.app))
        cls.routes = get_routes()

    def test_no_other_method_or_trailing_slash_alias_serves_a_protected_read(self) -> None:
        declared_writes = {(route.path, method) for route in main.app.routes
                           if isinstance(route, APIRoute) for method in route.methods if method != "GET"}
        with operator_session():
            for path in sorted(set(SITE_SCOPED) | set(ADMINISTRATOR) | HELD | set(DELEGATING) | set(SUPPRESSION_READS)):
                target = url(self.routes[path])
                base, _, query = target.partition("?")
                # Answered before the gate, with no data; an ownership, source retirement, suppression review or web
                # monitoring path is still no-store from request entry, and every other read sends no caching header.
                early_no_store = (path in OWNERSHIP_READS or path in SOURCE_RETIREMENT_READS or path in SUPPRESSION_READS
                                  or path in ROUTE_WIDE_NO_STORE)
                cache = "no-store" if early_no_store else None
                for method in ("HEAD", "OPTIONS", "PUT", "PATCH", "DELETE", "POST"):
                    if (path, method) in declared_writes:
                        continue  # A declared write keeps its own rules; checkpoint 3 owns it.
                    with self.subTest(path=path, method=method):
                        status, sent, body = self.server.exchange(method, target, session=True)
                        self.assertEqual(status, 405, body)
                        self.assertEqual(sent["Cache-Control"], cache)
                        # A HEAD response has no body to inspect; its 405 status is the evidence.
                        self.assertEqual(body, None if method == "HEAD" else {"detail": "Method Not Allowed"})
                # A trailing slash is not a second route: it only redirects to the declared, gated path.
                alias = base + "/" + ("?" + query if query else "")
                with self.subTest(path=path, alias=alias):
                    status, headers, body = self.server.exchange("GET", alias, session=True,
                                                                 follow_redirects=False)
                    self.assertEqual(status, 307, body)
                    # Source retirement marks only its exact paths at entry; its slash alias is a data-free redirect.
                    self.assertEqual(headers["Cache-Control"], None if path in SOURCE_RETIREMENT_READS else cache)
                    self.assertTrue(headers["location"].endswith(target), headers["location"])
                    self.assertIn(body, (None, ""))

    def test_route_wide_no_store_covers_exactly_the_web_monitoring_reads(self) -> None:
        self.assertIn(main.WebMonitoringNoStoreMiddleware, [entry.cls for entry in main.app.user_middleware])
        self.assertLessEqual(ROUTE_WIDE_NO_STORE, set(SITE_SCOPED))
        for path in sorted(self.routes):
            # Only the path's shape matters here; exempt reads have no request sample.
            base = re.sub(r"\{(\w+)(?::path)?\}", lambda match: SAMPLE_PATH.get(match.group(1), "sample"), path)
            with self.subTest(path=path):
                for candidate in (base, base.rstrip("/") + "/"):
                    self.assertEqual(bool(main.WEB_MONITORING_PATH.fullmatch(candidate)),
                                     path in ROUTE_WIDE_NO_STORE, candidate)


class NoStoreTests(unittest.TestCase):
    """Cookie-scoped reads are never cached: refusals, data and hidden-or-missing 404 alike."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = cls.enterClassContext(LiveServer(main.app))
        cls.routes = get_routes()

    def test_every_protected_read_refusal_is_no_store(self) -> None:
        with operator_session(administrator=False, sites={"site-a": "viewer"}):
            for path in sorted(set(SITE_SCOPED) | set(ADMINISTRATOR) | HELD | set(DELEGATING) | set(SUPPRESSION_READS)):
                for session in (False, True):
                    if session and (path in SITE_SCOPED or path in DELEGATING or path in SUPPRESSION_READS):
                        continue  # Not sent: a permitted read would reach the store. See the gated sweep.
                    with self.subTest(path=path, session=session):
                        status, headers, _ = self.server.exchange("GET", url(self.routes[path]), session=session)
                        self.assertIn(status, (401, 403))
                        self.assertEqual(headers["Cache-Control"], "no-store")

    def test_data_and_hidden_or_missing_reads_are_no_store(self) -> None:
        store = unittest.mock.Mock()
        store.list_findings.return_value = {"items": [], "total": 0, "limit": 50, "offset": 0, "truncated": False}
        store.finding_site.return_value = "site-b"
        with operator_session(administrator=False, sites={"site-a": "viewer"}),                 patch("app.main._finding_store", return_value=store):
            listed = self.server.exchange("GET", "/api/v1/findings", session=True)
            hidden = self.server.exchange("GET", "/api/v1/findings/fnd_" + "a" * 32, session=True)
        self.assertEqual((listed[0], listed[1]["Cache-Control"]), (200, "no-store"))
        self.assertEqual((hidden[0], hidden[1]["Cache-Control"]), (404, "no-store"))

    def test_public_and_machine_routes_keep_their_caching_headers(self) -> None:
        collector = {"X-OpenAssetWatch-Collector-Token": "fixture-collector-token"}
        # The policy lookup is stubbed so no database is reached; no assigned policy means the default.
        with patch.dict("os.environ", {"OPENASSETWATCH_COLLECTOR_TOKEN": collector["X-OpenAssetWatch-Collector-Token"]}),                 patch("app.main.find_assigned_collector_policy", return_value=None) as lookup:
            for path, headers, status in (("/health", None, 200), ("/api/v1/releases/agent", None, 200),
                                          ("/api/v1/collectors/policy?collector_id=collector-a", None, 401),
                                          ("/api/v1/collectors/policy?collector_id=collector-a", collector, 200)):
                with self.subTest(path=path, credential=bool(headers)):
                    answered, sent, body = self.server.exchange("GET", path, headers=headers)
                    self.assertEqual(answered, status, body)
                    self.assertIsNone(sent["Cache-Control"])
        self.assertEqual(lookup.call_count, 1)
        self.assertEqual(body, main.default_collector_policy_payload())


class PublicLegacyReadTests(unittest.TestCase):
    """The agent release metadata stays anonymous and the token adds nothing to it."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = cls.enterClassContext(LiveServer(main.app))

    def test_anonymous_callers_get_the_exact_release_metadata(self) -> None:
        status, body = self.server.request("GET", "/api/v1/releases/agent")
        self.assertEqual(status, 200)
        self.assertEqual(body, RELEASE_METADATA)
        self.assertEqual(list(body), list(RELEASE_METADATA))

    def test_the_administrative_token_and_a_session_confer_nothing_more(self) -> None:
        with patch.dict("os.environ", {"OPENASSETWATCH_ADMIN_TOKEN": TOKEN}), operator_session():
            for arguments in ({"token": TOKEN}, {"token": "wrong-token"}, {"session": True},
                              {"session": True, "token": TOKEN}):
                with self.subTest(**arguments):
                    self.assertEqual(self.server.request("GET", "/api/v1/releases/agent", **arguments),
                                     (200, RELEASE_METADATA))

    def test_the_route_reads_no_credential(self) -> None:
        route = get_routes()["/api/v1/releases/agent"]
        self.assertEqual(protection(route), ("none", None))
        self.assertEqual(route.dependant.header_params, [])
        self.assertEqual(route.dependant.cookie_params, [])
        self.assertEqual(list(inspect.signature(route.endpoint).parameters), [])


class AdministratorReadGateTests(unittest.TestCase):
    def test_an_administrator_session_passes_and_records_activity(self) -> None:
        with operator_session(), patch("app.operator_access_api._activity") as activity:
            for permission in ("identity.manage", "policies.manage"):
                with operator_admin_read(operator_request(), permission):
                    pass
        self.assertEqual(activity.call_count, 2)

    def test_a_refused_read_records_no_activity(self) -> None:
        with operator_session(administrator=False, sites={"site-a": "admin"}), \
                patch("app.operator_access_api._activity") as activity:
            with self.assertRaises(OperatorAccessError):
                with operator_admin_read(operator_request(), "identity.manage"):
                    pass
        activity.assert_not_called()


class EntityScopedReadTests(unittest.TestCase):
    """Scoped value completion, read through the mounted application: one flat route, the requested entity's
    permission at the real gate, refusals before any count, and no-store on every answer the gate marks."""

    PATH = "/api/v1/scoped-query-values"

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = cls.enterClassContext(LiveServer(main.app))

    def target(self, entity: str) -> str:
        return f"{self.PATH}?entity={entity}&field={ENTITY_SAMPLE_FIELD[entity]}"

    def test_the_read_is_mounted_once_as_a_flat_route_with_its_module_endpoint(self) -> None:
        from app import operator_access_api
        from app import scoped_query_values as sqv

        self.assertEqual(set(ENTITY_SCOPED), {self.PATH})
        # Flat: every application entry is a plain route with a path, never an included router.
        self.assertTrue(all(isinstance(getattr(route, "path", None), str) for route in main.app.routes))
        mounted = [route for route in main.app.routes if getattr(route, "path", None) == self.PATH]
        self.assertEqual(len(mounted), 1)
        route = mounted[0]
        self.assertIsInstance(route, APIRoute)
        self.assertIs(route.endpoint, sqv.scoped_query_values)
        self.assertEqual(route.methods, {"GET"})
        self.assertEqual([(sorted(r.methods), r.path) for r in sqv.router.routes], [(["GET"], self.PATH)])
        # Every response, framework refusals included, is marked for no-store before the endpoint runs.
        self.assertIn(operator_access_api.mark_protected_request, [dependency.dependency for dependency in route.dependencies])

    def test_the_endpoint_validates_then_enters_the_entity_permission_gate_and_answers_only_inside_it(self) -> None:
        import ast
        import textwrap

        from app import operator_access_api
        from app import scoped_query_values as sqv

        function = ast.parse(textwrap.dedent(inspect.getsource(sqv.scoped_query_values))).body[0]
        statements = [statement for statement in function.body
                      if not (isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant))]
        self.assertEqual([ast.unparse(statement) for statement in statements[:2]],
                         ["mark_protected_request(request)", "query = parse_request(request.query_params.multi_items())"])
        self.assertEqual(len(statements), 3)
        gate = statements[2]
        self.assertIsInstance(gate, ast.With)
        self.assertEqual([ast.unparse(item) for item in gate.items],
                         ["operator_read_sites(request, ENTITIES[query.entity].permission) as gate_sites"])
        returns = [node for node in ast.walk(function) if isinstance(node, ast.Return)]
        inside = {id(node) for statement in gate.body for node in ast.walk(statement)}
        self.assertTrue(returns and all(id(node) in inside for node in returns), "every answer comes from the gate")
        counted = [node for node in ast.walk(function) if isinstance(node, ast.Call) and ast.unparse(node.func) == "compute_values"]
        self.assertEqual(len(counted), 1)
        self.assertIn(id(counted[0]), inside)
        self.assertEqual(ast.unparse(counted[0]), "compute_values(query, token=token, gate_sites=gate_sites)")
        # The names resolve to the real gate and marker, and each entity names exactly its accepted permission.
        self.assertIs(sqv.operator_read_sites, operator_access_api.operator_read_sites)
        self.assertIs(sqv.mark_protected_request, operator_access_api.mark_protected_request)
        self.assertEqual({name: entity.permission for name, entity in sqv.ENTITIES.items()}, ENTITY_SCOPED[self.PATH])

    def test_each_entity_enters_the_real_gate_with_its_own_permission_and_counts_only_its_sites(self) -> None:
        from app import scoped_query_values as sqv

        real = sqv.operator_read_sites
        entered: list[str] = []
        counted: list[tuple[str, object]] = []

        def recording(request: object, permission: str) -> object:
            entered.append(permission)
            return real(request, permission)

        def compute(query: object, *, token: str, gate_sites: object) -> dict[str, object]:
            counted.append((query.entity, gate_sites))
            return sqv.counted_reply(query, [], matched_total=0)

        for administrator, sites, expected in ((False, {"site-a": "viewer"}, ("site-a",)), (True, None, None)):
            with operator_session(administrator=administrator, sites=sites), \
                    patch.object(sqv, "operator_read_sites", recording), patch.object(sqv, "compute_values", compute):
                for entity, permission in ENTITY_SCOPED[self.PATH].items():
                    entered.clear()
                    counted.clear()
                    with self.subTest(entity=entity, administrator=administrator):
                        status, headers, body = self.server.exchange("GET", self.target(entity), session=True)
                        self.assertEqual(status, 200, body)
                        self.assertEqual(headers["Cache-Control"], "no-store")
                        self.assertEqual((body["entity"], body["field"]), (entity, ENTITY_SAMPLE_FIELD[entity]))
                        self.assertEqual(entered, [permission])
                        self.assertEqual(counted, [(entity, expected)])

    def test_refusals_are_answered_before_any_count_and_never_cached(self) -> None:
        from app import scoped_query_values as sqv

        refused = unittest.mock.Mock(side_effect=AssertionError("a refused request reached the count"))
        with operator_session(administrator=False, sites={"site-a": "viewer"}), \
                patch.dict("os.environ", {"OPENASSETWATCH_ADMIN_TOKEN": TOKEN}), patch.object(sqv, "compute_values", refused):
            for entity in ENTITY_SCOPED[self.PATH]:
                for arguments, expected in (({"session": False}, (401, "authentication_required")),
                                            ({"session": False, "token": TOKEN}, (401, "authentication_required")),
                                            ({"session": True, "token": TOKEN}, (400, "ambiguous_principal"))):
                    with self.subTest(entity=entity, **arguments):
                        status, headers, body = self.server.exchange("GET", self.target(entity), **arguments)
                        self.assertEqual((status, body.get("code")), expected)
                        self.assertEqual(headers["Cache-Control"], "no-store")
            # Requests outside the allowlist get fixed refusals; a filter of the other entity is not accepted.
            for query, code in (("entity=operators&field=username", "unsupported_entity"),
                                ("entity=findings&field=title", "unsupported_field"),
                                ("entity=findings&field=severity&authorized_sites=site-b", "unsupported_parameter"),
                                ("entity=inventory&field=os&severity=high", "unsupported_parameter"),
                                ("entity=findings&field=os", "unsupported_field")):
                with self.subTest(query=query):
                    status, headers, body = self.server.exchange("GET", f"{self.PATH}?{query}", session=True)
                    self.assertEqual((status, body.get("code")), (400, code))
                    self.assertEqual(headers["Cache-Control"], "no-store")
        refused.assert_not_called()

    def test_no_other_method_or_trailing_slash_alias_serves_the_read(self) -> None:
        with operator_session():
            for entity in ENTITY_SCOPED[self.PATH]:
                target = self.target(entity)
                for method in ("HEAD", "OPTIONS", "PUT", "PATCH", "DELETE", "POST"):
                    with self.subTest(entity=entity, method=method):
                        status, sent, body = self.server.exchange(method, target, session=True)
                        self.assertEqual(status, 405, body)
                        self.assertIsNone(sent["Cache-Control"])  # Answered before the endpoint; no data.
                        self.assertEqual(body, None if method == "HEAD" else {"detail": "Method Not Allowed"})
                base, _, query = target.partition("?")
                with self.subTest(entity=entity, alias="trailing slash"):
                    status, headers, body = self.server.exchange("GET", f"{base}/?{query}", session=True,
                                                                 follow_redirects=False)
                    self.assertEqual(status, 307, body)
                    self.assertIsNone(headers["Cache-Control"])
                    self.assertTrue(headers["location"].endswith(target), headers["location"])


class InventoryListFilterRouteTests(unittest.TestCase):
    """The inventory list's optional typed filters, through the real HTTP stack and the real gate: the session is
    proven before any filter is read, the filters reach the list only as exact bound values next to the gate's own
    sites, and every answer, refusals included, is no-store."""

    PATH = "/api/v1/control-tower/assets"

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = cls.enterClassContext(LiveServer(main.app))

    def test_the_route_keeps_its_site_gate_and_permission(self) -> None:
        self.assertEqual(SITE_SCOPED[self.PATH], "inventory.read")
        self.assertEqual(protection(get_routes()[self.PATH]), ("site", "inventory.read"))

    def test_filters_reach_the_list_exactly_and_never_widen_the_gate_sites(self) -> None:
        query = "platform=linux&os=Windows%2011&observation_source=local-inventory&delivery_state=live&site_id=site-b"
        for administrator, sites, expected in ((False, {"site-a": "viewer"}, ("site-a",)), (True, None, None)):
            listed = unittest.mock.Mock(return_value=[{"asset_key": "k", "asset_id": "a", "site_id": "site-a"}])
            with self.subTest(administrator=administrator), operator_session(administrator=administrator, sites=sites), \
                    patch("app.main.list_control_tower_assets", listed):
                status, headers, body = self.server.exchange("GET", f"{self.PATH}?{query}", session=True)
                self.assertEqual(status, 200, body)
                self.assertEqual(headers["Cache-Control"], "no-store")
                self.assertEqual(body, {"assets": listed.return_value})
                # A foreign site_id is one more equality next to the gate's sites, never a replacement for them.
                listed.assert_called_once_with(authorized_sites=expected, site_id="site-b", inventory_filters={
                    "delivery_state": "live", "observation_source": "local-inventory", "os": "Windows 11",
                    "platform": "linux"})

    def test_no_parameter_keeps_the_unfiltered_list(self) -> None:
        listed = unittest.mock.Mock(return_value=[])
        with operator_session(administrator=False, sites={"site-a": "viewer"}), \
                patch("app.main.list_control_tower_assets", listed):
            status, headers, body = self.server.exchange("GET", self.PATH, session=True)
        self.assertEqual((status, body, headers["Cache-Control"]), (200, {"assets": []}, "no-store"))
        listed.assert_called_once_with(authorized_sites=("site-a",), site_id=None, inventory_filters={})

    def test_an_anonymous_caller_is_refused_before_any_filter_is_read(self) -> None:
        listed = unittest.mock.Mock(side_effect=AssertionError("an anonymous request reached the list"))
        parse = unittest.mock.Mock(side_effect=AssertionError("an anonymous request reached the parser"))
        with operator_session(), patch("app.main.list_control_tower_assets", listed), \
                patch("app.main.parse_inventory_list_filters", parse, create=True):
            for query in ("os=a", "authorized_sites=site-b", "os=a&os=b", "bogus=%00"):
                with self.subTest(query=query):
                    status, headers, body = self.server.exchange("GET", f"{self.PATH}?{query}", session=False)
                    self.assertEqual((status, body.get("code")), (401, "authentication_required"))
                    self.assertEqual(headers["Cache-Control"], "no-store")
        listed.assert_not_called()
        parse.assert_not_called()

    def test_refused_filters_never_reach_the_list(self) -> None:
        listed = unittest.mock.Mock(side_effect=AssertionError("a refused request reached the list"))
        with operator_session(administrator=False, sites={"site-a": "viewer"}), \
                patch("app.main.list_control_tower_assets", listed):
            for query, code in (("authorized_sites=site-b", "unsupported_parameter"),
                                ("sites=site-b", "unsupported_parameter"),
                                ("limit=5", "unsupported_parameter"),
                                ("hostname=h", "unsupported_parameter"),
                                ("os=a&os=b", "unsupported_parameter"),
                                ("site_id=site-a&site_id=site-b", "unsupported_parameter"),
                                ("os=", "invalid_filter"),
                                ("platform=%7F", "invalid_filter"),
                                ("os=" + "x" * 161, "invalid_filter")):
                with self.subTest(query=query):
                    status, headers, body = self.server.exchange("GET", f"{self.PATH}?{query}", session=True)
                    self.assertEqual((status, body.get("code") if isinstance(body, dict) else body), (400, code))
                    self.assertEqual(headers["Cache-Control"], "no-store")
        listed.assert_not_called()


if __name__ == "__main__":
    unittest.main()
