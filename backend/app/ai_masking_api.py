"""AI data masking preview route (EXPERIMENTAL).

``POST /api/v1/ai/masking/preview`` shows an operator what the AI Advisor's
model input for one site would look like once masked under a masking policy.

* The gate is the Advisor's: one operator session, a trusted ``Origin``, the
  session's CSRF token and ``advisor.query`` on exactly one site. The
  administrative token is never a credential. A foreign or missing site,
  asset or finding is refused alike.
* The input is built by the Advisor's own path (``run_advisor``) from the
  site's evidence under the operator's current grant, with a capture-only
  provider in place of a model. No provider is configured, probed or
  contacted, and nothing leaves the backend.
* The policy is checked before anything is read; an unknown policy, or one
  that would unmask secrets, is refused. If the site record cannot be read or
  masking cannot be verified, nothing is shown.
* The response lists placeholders with their class only. The placeholder
  mapping is discarded when the request ends. Access is checked again before
  disclosure. The preview, every masking refusal after the gate and access
  lost before disclosure are audited with counts and codes only, never values.
  Scope refusals (a foreign or missing asset or finding, an ambiguous scope)
  are answered like the Advisor query's and are not audited.

Masking is not applied to Advisor answers yet; the preview reports this.
The router is built by ``build_ai_masking_router``; ``app.main`` mounts its
route flat with the Advisor's own stores, marks the exact path no-store at
request entry, so early refusals are covered too, and bounds the body at
``MAX_PREVIEW_BODY_BYTES`` before it is read.
"""

from __future__ import annotations

from typing import Any, Callable, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.exc import SQLAlchemyError

from .ai_advisor import (
    MAX_PROVIDER_CONTEXT_CHARS,
    AdvisorQueryRequest,
    GeneratedAnswer,
    ProviderOutputError,
    ReadOnlyHubTools,
    run_advisor,
)
from .ai_masking import (
    LOCKED_CLASSES,
    MASKING_CLASSES,
    POLICY_VERSION,
    MaskingRefused,
    known_identifiers,
    mask_model_input,
    parse_masking_policy,
    serialize_model_context,
)
from .operator_access import OperatorAccessError
from .operator_access_api import (
    mark_protected_request,
    operator_site_done,
    operator_site_post,
    operator_site_reconfirm,
    record_site_action,
)

PREVIEW_PATH = "/api/v1/ai/masking/preview"
PREVIEW_VERSION = "oaw.ai-masking.preview.v1"
PREVIEW_PERMISSION = "advisor.query"
# The largest valid request (200 terms of 128 characters, the question and the previous question) is about 320 KB
# even with every character escaped as a JSON surrogate pair; no valid request needs more.
MAX_PREVIEW_BODY_BYTES = 512 << 10
AUDIT_EVENT = "advisor-masking-preview"
LIMITATIONS = (
    "Experimental: masking is previewed only and is not applied to Advisor answers yet.",
    "Detection in free text is pattern based; an unusual name or a value inside encoded text can be missed.",
    "Context can still identify a site: product names, versions, paths and counts stay readable.",
    "Placeholder numbers follow first appearance and are not stable between previews of different input.",
)
_NO_STORE = {"Cache-Control": "no-store"}
_TOKEN_PATTERN = r"^[A-Z]+(?:_[A-Z]+)*_[0-9]+(?:/[0-9]{1,3})?$"


def invalid_preview_request() -> JSONResponse:
    """The answer to a preview request the schema refuses: fixed, no-store and naming nothing from the request.

    The framework's default echoes the refused input, and input the response cannot encode (a lone surrogate from a
    JSON escape) becomes a server error whose log holds the submitted question. Neither may happen on this path.
    """

    return JSONResponse(status_code=422, content={"detail": "the masking preview request is invalid",
                                                  "code": "invalid_request"}, headers=_NO_STORE)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class MaskingPreviewRequest(_Strict):
    previous_question: str | None = Field(default=None, min_length=3, max_length=500)
    question: str = Field(..., min_length=3, max_length=500)
    site_id: str | None = Field(default=None, min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._-]+$")
    asset_id: str | None = Field(default=None, min_length=1, max_length=160)
    finding_id: str | None = Field(default=None, pattern=r"^fnd_[0-9a-f]{32}$")
    # Parsed by the masking engine, which refuses anything it does not know.
    policy: dict[str, Any] | None = None


class MaskingClassView(_Strict):
    masking_class: str
    masked: bool
    locked: bool


class MaskingPolicyView(_Strict):
    version: Literal["oaw.ai-masking.policy.v1"]
    classes: list[MaskingClassView]
    operator_term_count: int = Field(ge=0)


class PlaceholderView(_Strict):
    token: str = Field(pattern=_TOKEN_PATTERN)
    masking_class: str
    kind: str | None = None


class MaskingPreviewResponse(_Strict):
    preview_version: Literal["oaw.ai-masking.preview.v1"]
    status: Literal["experimental"]
    site_id: str
    policy: MaskingPolicyView
    question: str
    context: str
    context_chars: int = Field(ge=0)
    provider_context_limit: int
    within_provider_limit: bool
    placeholders: list[PlaceholderView]
    class_counts: dict[str, int]
    tools_used: list[str]
    sent_to_model: Literal[False]
    mapping_retained: Literal[False]
    applied_to_advisor_runs: Literal[False]
    limitations: list[str]


class _CaptureProvider:
    """Stands where a model would: keeps the prepared input and sends nothing."""

    name = "masking-preview"
    mode: Literal["demo"] = "demo"

    def __init__(self) -> None:
        self.question: str | None = None
        self.context: dict[str, Any] | None = None

    def generate(self, *, question: str, context: dict[str, Any]) -> GeneratedAnswer:
        self.question, self.context = question, context
        return GeneratedAnswer(answer="Masking preview only; nothing was sent.")


def _known(tools: ReadOnlyHubTools, site_id: str) -> list[tuple[str, str]]:
    """Identifiers the server holds for the site. Without its site record, nothing is prepared."""

    site = next((item for item in tools.sites if item.get("site_id") == site_id), None)
    name = site.get("name") if site else None
    if not isinstance(name, str) or not name.strip():
        raise MaskingRefused("masking_context_incomplete",
                             "the site record could not be read; nothing was prepared", status=422)
    known = [("site_names", site_id), ("site_names", name)]
    description = site.get("description")
    if isinstance(description, str) and description.strip():
        known.append(("site_names", description))
    return known + known_identifiers([*tools.assets, *tools.sensors, *tools.findings])


def _refused(request: Request, context: dict[str, Any], code: str) -> None:
    record_site_action(request, context, event_type=AUDIT_EVENT, outcome="refused",
                       reason=f"masking preview refused: {code}")


def build_ai_masking_router(
    *,
    finding_store: Callable[[], Any],
    site_tools: Callable[..., ReadOnlyHubTools],
) -> APIRouter:
    """The preview route. ``site_tools`` is the Advisor's site-scoped evidence builder."""

    router = APIRouter()

    @router.post(PREVIEW_PATH, response_model=MaskingPreviewResponse,
                 dependencies=[Depends(mark_protected_request)])
    def ai_masking_preview(payload: MaskingPreviewRequest, request: Request) -> Any:
        context = operator_site_post(request, PREVIEW_PERMISSION, payload.site_id)
        site_id = context["site_id"]
        try:
            policy = parse_masking_policy(payload.policy)
            finding = None
            if payload.finding_id:
                store = finding_store()
                if store.finding_site(payload.finding_id) != site_id:
                    raise HTTPException(status_code=404, detail="finding not found")
                finding = store.get_finding(payload.finding_id)
                if finding is None or finding.get("site_id") != site_id:
                    raise HTTPException(status_code=404, detail="finding not found")
                if payload.asset_id and finding.get("asset_id") != payload.asset_id:
                    raise OperatorAccessError(400, "ambiguous_scope", "the finding and the asset do not match")
            tools = site_tools(site_id, administrator=bool(context["administrator"]), finding=finding)
            if payload.asset_id and not any(asset["asset_id"] == payload.asset_id for asset in tools.assets):
                raise HTTPException(status_code=404, detail="asset not found")
            known = _known(tools, site_id)
            capture = _CaptureProvider()
            advisor_view = run_advisor(
                request=AdvisorQueryRequest(
                    question=payload.question,
                    previous_question=payload.previous_question,
                    site_id=site_id,
                    asset_id=payload.asset_id or (finding or {}).get("asset_id"),
                    finding_id=payload.finding_id,
                ),
                tools=tools,
                provider=capture,
            )
            if capture.question is None or capture.context is None:
                raise MaskingRefused("masking_context_incomplete", "no model input was prepared", status=422)
            try:
                masked = mask_model_input(question=capture.question, context=capture.context, policy=policy,
                                          known=known)
            except MaskingRefused:
                raise
            except Exception:  # noqa: BLE001 - an error message could hold a value; refuse without it.
                raise MaskingRefused("masking_verification_failed",
                                     "masking could not be verified; nothing was prepared", status=500) from None
        except MaskingRefused as exc:
            _refused(request, context, exc.code)
            return JSONResponse(status_code=exc.status, content={"detail": exc.summary, "code": exc.code},
                                headers=_NO_STORE)
        except ProviderOutputError:
            raise OperatorAccessError(400, "ambiguous_scope", "the question names assets in more than one place; "
                                                              "select one asset") from None
        except SQLAlchemyError as exc:
            raise HTTPException(status_code=500, detail="failed to load AI Advisor evidence") from exc
        try:
            operator_site_reconfirm(request, context, PREVIEW_PERMISSION)
        except OperatorAccessError:
            _refused(request, context, "access_ended_before_disclosure")
            raise
        serialized = serialize_model_context(masked.context)
        record_site_action(request, context, event_type=AUDIT_EVENT, outcome="succeeded",
                           reason=f"masking preview: {len(masked.placeholders)} placeholders under {POLICY_VERSION}")
        operator_site_done(context)
        return {
            "preview_version": PREVIEW_VERSION,
            "status": "experimental",
            "site_id": site_id,
            "policy": {
                "version": policy.version,
                "classes": [{"masking_class": name, "masked": policy.masked(name), "locked": name in LOCKED_CLASSES}
                            for name in MASKING_CLASSES],
                "operator_term_count": len(policy.operator_terms),
            },
            "question": masked.question,
            "context": serialized,
            "context_chars": len(serialized),
            "provider_context_limit": MAX_PROVIDER_CONTEXT_CHARS,
            "within_provider_limit": len(serialized) <= MAX_PROVIDER_CONTEXT_CHARS,
            "placeholders": [{"token": item.token, "masking_class": item.masking_class, "kind": item.kind}
                             for item in masked.placeholders],
            "class_counts": dict(masked.class_counts),
            "tools_used": list(advisor_view.tools_used),
            "sent_to_model": False,
            "mapping_retained": False,
            "applied_to_advisor_runs": False,
            "limitations": list(LIMITATIONS),
        }

    return router
