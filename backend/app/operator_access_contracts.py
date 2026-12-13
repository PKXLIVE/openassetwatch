"""Request and response shapes for operator access (accepted Operator Access Contracts).

Password fields are bounded strings here; the 12-to-256-character policy is
checked by ``operator_access.check_password_policy`` so a violation returns
``400 password_policy`` rather than a validation error.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .operator_access import MAX_PASSWORD_INPUT

SiteRole = Literal["viewer", "responder", "reviewer"]
_STRICT = ConfigDict(extra="forbid", strict=True)
_Password = Field(max_length=MAX_PASSWORD_INPUT)
_Revision = Field(ge=1, le=2_000_000_000)


class LoginChallengeResponse(BaseModel):
    login_token: str
    expires_at: datetime


class LoginRequest(BaseModel):
    model_config = _STRICT
    username: str = Field(max_length=256)
    password: str = _Password


class ReauthenticateRequest(BaseModel):
    model_config = _STRICT
    password: str = _Password


class PasswordChangeRequest(BaseModel):
    model_config = _STRICT
    current_password: str = _Password
    new_password: str = _Password


class SessionAccount(BaseModel):
    operator_id: str
    username: str
    display_name: str
    must_change_password: bool


class SessionSite(BaseModel):
    site_id: str
    name: str
    role: SiteRole
    permissions: list[str]


class SessionView(BaseModel):
    account: SessionAccount
    administrator: bool
    global_permissions: list[str]
    sites: list[SessionSite]
    csrf_token: str
    authenticated_at: datetime
    idle_expires_at: datetime
    expires_at: datetime


class SessionSummary(BaseModel):
    session_id: str
    current: bool
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    client_address: str | None
    user_agent: str | None


class SessionList(BaseModel):
    items: list[SessionSummary]


class OperatorSite(BaseModel):
    site_id: str
    role: SiteRole


class OperatorSummary(BaseModel):
    operator_id: str
    username: str
    display_name: str
    status: Literal["active", "disabled"]
    administrator: bool
    must_change_password: bool
    sites: list[OperatorSite]
    revision: int
    created_at: datetime
    updated_at: datetime
    last_login_at: datetime | None


class OperatorPage(BaseModel):
    items: list[OperatorSummary]
    total: int
    limit: int
    offset: int


class AuthEvent(BaseModel):
    event_id: int
    occurred_at: datetime
    event_type: str
    operator_id: str | None
    subject_operator_id: str | None
    site_id: str | None
    client_address: str | None
    outcome: Literal["succeeded", "refused"]


class AuthEventPage(BaseModel):
    items: list[AuthEvent]
    total: int
    limit: int
    offset: int


class CreateOperatorRequest(BaseModel):
    model_config = _STRICT
    username: str = Field(max_length=256)
    display_name: str = Field(max_length=256)
    temporary_password: str = _Password
    administrator: bool


class StatusChangeRequest(BaseModel):
    model_config = _STRICT
    expected_revision: int = _Revision
    reason: str = Field(max_length=1000)


class PasswordResetRequest(BaseModel):
    model_config = _STRICT
    expected_revision: int = _Revision
    temporary_password: str = _Password


class AdministratorChangeRequest(BaseModel):
    model_config = _STRICT
    expected_revision: int = _Revision
    administrator: bool


class SiteGrantRequest(BaseModel):
    model_config = _STRICT
    expected_revision: int = _Revision
    site_id: str = Field(min_length=1, max_length=128)
    role: SiteRole


class SiteGrantRevokeRequest(BaseModel):
    model_config = _STRICT
    expected_revision: int = _Revision


class SessionsRevokeRequest(BaseModel):
    model_config = _STRICT
    reason: str = Field(max_length=1000)


class AdvisorConfiguration(BaseModel):
    model_config = _STRICT
    provider: Literal["demo", "openai-compatible"]
    model: str | None = Field(max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/-]*$")
    revision: int = _Revision
