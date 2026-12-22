"""EXPERIMENTAL. Site-scoped source retirement routes, registered in app.main.

Every response on these exact paths is no-store, including refusals sent before routing (body limits run in
app.main's bounded-body middleware, which marks these paths at request entry).

Every route needs the administrator-only ``ingestion.manage`` permission on one named site. Retiring and
re-enabling also need a recent sign-in (step-up), carry the revision the operator was shown and a request
identifier that makes a retry answer with the recorded outcome instead of acting twice.
"""
import hashlib

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.exc import IntegrityError, OperationalError

from . import database
from . import source_retirement_store as store
from .operator_access import RECENT_AUTHENTICATION, OperatorAccessError
from .operator_access_store import SqlOperatorAccessStore, database_clock
from .operator_access_api import (
    mark_protected_request, operator_client_address, operator_read_sites, operator_site_done, operator_site_post,
    operator_site_reconfirm, record_site_action,
)

PERMISSION = "ingestion.manage"
router = APIRouter(dependencies=[Depends(mark_protected_request)])


def _refused(error: store.SourceRetirementError) -> OperatorAccessError:
    return OperatorAccessError(error.status, error.code, error.message)


def _no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"


@router.post("/api/v1/sites/{site_id}/source-retirements/preview")
def preview_source_retirement(site_id: str, body: store.PreviewRequest, request: Request, response: Response):
    context = operator_site_post(request, PERMISSION, site_id)
    try:
        with database.get_engine().execution_options(isolation_level="REPEATABLE READ").begin() as conn:
            result = store.preview(conn, site_id, body.source)
    except store.SourceRetirementError as error:
        raise _refused(error) from None
    operator_site_reconfirm(request, context, PERMISSION)
    operator_site_done(context)
    _no_store(response)
    return result


@router.post("/api/v1/sites/{site_id}/source-retirements")
def change_source_retirement(site_id: str, body: store.ChangeRequest, request: Request, response: Response):
    # Same checks as operator_site_admin_post, split so an identified operator's refusal is audited.
    # inventory.read is held by every site role and every administrator; it only identifies the caller here.
    context = operator_site_post(request, "inventory.read", site_id)
    key = store.source_key(body.source)

    def deny(code: str, message: str) -> OperatorAccessError:
        record_site_action(request, context, event_type="source-retirement", outcome="refused",
                           reason=f"{code} {key} {body.action}")
        return OperatorAccessError(403, code, message)

    if not context["administrator"]:
        raise deny("permission_denied", "this action is not allowed")
    if context["now"] - context["authenticated_at"] > RECENT_AUTHENTICATION:
        raise deny("recent_authentication_required", "confirm your password to continue")
    operator_site_reconfirm(request, context, PERMISSION)
    client = operator_client_address(request)
    attempt = hashlib.sha256(body.request_id.encode("ascii")).hexdigest()

    def audit(conn, outcome: str, detail: str) -> None:
        SqlOperatorAccessStore._event(
            conn, at=database_clock(conn), event_type="source-retirement", outcome=outcome,
            operator_id=context["operator_id"], site_id=site_id, client_address=client, attempt=attempt,
            reason=detail[:500])

    def refused(code: str) -> None:
        # The change rolled back; its refusal is audited on its own. An unaudited refusal is a server error.
        with database.get_engine().begin() as conn:
            audit(conn, "refused", f"{code} {key} {body.action}")

    try:
        with database.get_engine().execution_options(isolation_level="READ COMMITTED").begin() as conn:
            result = store.change(conn, site_id, body, actor_id=context["operator_id"])
            event = result["event"]
            audit(conn, "succeeded", f"{key} {body.action} r{event['revision']}"
                  f"{' replayed' if result['replayed'] else ''}: {event['reason']}")
            # The same session must still hold the authority before the change commits.
            operator_site_reconfirm(request, context, PERMISSION)
    except store.SourceRetirementError as error:
        if error.status in (404, 409):
            # Conflicts and probes for sources outside this site are both kept in the trail.
            refused(error.code)
        raise _refused(error) from None
    except OperatorAccessError as error:
        refused(error.code or "permission_denied")
        raise
    except IntegrityError as exc:
        # Two attempts raced on one request identifier for different sources, or on one revision.
        constraint = getattr(getattr(exc.orig, "diag", None), "constraint_name", None)
        code = "request_conflict" if constraint == "source_retirement_events_site_id_request_id_key" else "revision_conflict"
        refused(code)
        message = ("the request identifier was used for another change" if code == "request_conflict"
                   else "the source changed; preview it again")
        raise OperatorAccessError(409, code, message) from None
    except OperationalError as exc:
        # Never replay an operator decision after a lost snapshot.
        if getattr(exc.orig, "pgcode", None) not in ("40001", "40P01"):
            raise
        refused("revision_conflict")
        raise OperatorAccessError(409, "revision_conflict", "the source changed; preview it again") from None
    operator_site_done(context)
    _no_store(response)
    return result


@router.get("/api/v1/sites/{site_id}/source-retirements")
def list_source_retirements(site_id: str, request: Request, response: Response):
    # Only an administrator holds ingestion.manage; any other session sees no site here. The permission is written
    # out so the protected-read inventory can classify this route.
    with operator_read_sites(request, "ingestion.manage") as sites:
        if sites is not None and site_id not in sites:
            raise OperatorAccessError(404, None, "site not found")
        try:
            with database.get_engine().execution_options(isolation_level="REPEATABLE READ").begin() as conn:
                result = store.list_sources(conn, site_id)
        except store.SourceRetirementError as error:
            raise _refused(error) from None
    _no_store(response)
    return result
