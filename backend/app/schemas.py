from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

Role = Literal["admin", "analyst", "viewer"]
Criticality = Literal["low", "medium", "high", "critical"]


class RegisterIn(BaseModel):
    email: str = Field(max_length=255)
    password: str = Field(min_length=12, max_length=128)
    organization: str = Field(min_length=2, max_length=100)

    @field_validator("email")
    @classmethod
    def _email(cls, v: str) -> str:
        v = v.strip().lower()
        if "@" not in v or v.startswith("@") or v.endswith("@") or " " in v:
            raise ValueError("invalid email")
        return v


class LoginIn(BaseModel):
    email: str
    password: str
    otp: str | None = Field(default=None, max_length=32)  # TOTP code or a one-time recovery code


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"


class AssetIn(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    kind: Literal["application", "repository", "container", "infrastructure", "domain"]
    criticality: Criticality = "medium"
    environment: Literal["production", "staging", "development"] = "production"
    internet_exposed: bool = False
    owner: str | None = Field(default=None, max_length=255)
    project_id: int | None = None


class AssetOut(AssetIn):
    id: int
    created_at: datetime
    model_config = {"from_attributes": True}


class RelationshipIn(BaseModel):
    source_id: int
    target_id: int
    relation: Literal["contains", "runs", "deployed_in", "supports"]


class ScanIn(BaseModel):
    path: str = Field(max_length=1000)
    scanners: list[str] | None = None


class FindingOut(BaseModel):
    id: int
    asset_id: int
    scanner: str
    category: str
    rule_id: str
    title: str
    severity: str
    confidence: str
    file_path: str | None
    line: int | None
    package: str | None
    package_version: str | None
    cve_id: str | None
    fixed_version: str | None
    remediation: str | None
    evidence: dict
    status: str
    assignee_id: int | None = None
    due_date: datetime | None = None
    verified_at: datetime | None = None
    model_config = {"from_attributes": True}


class StatusChangeIn(BaseModel):
    status: Literal["open", "acknowledged", "in_progress", "remediated", "accepted_risk", "false_positive", "reopened"]
    comment: str | None = Field(default=None, max_length=2000)


class AssignIn(BaseModel):
    assignee_id: int | None = None
    due_date: datetime | None = None


class CommentIn(BaseModel):
    text: str = Field(min_length=1, max_length=2000)


class SbomIn(BaseModel):
    path: str = Field(max_length=1000)


class AskIn(BaseModel):
    question: str = Field(min_length=3, max_length=500)


class ScopeIn(BaseModel):
    domain: str = Field(min_length=3, max_length=253)
    statement: str = Field(min_length=20, max_length=1000, description="Attestation that you own or are authorized to assess this domain")
    authorization_confirmed: bool
    allow_private: bool = False

    @field_validator("authorization_confirmed")
    @classmethod
    def _must_confirm(cls, v: bool) -> bool:
        if not v:
            raise ValueError("You must confirm you are authorized to assess this domain")
        return v


class AssessIn(BaseModel):
    ports: list[int] | None = Field(default=None, max_length=11)


class MemberIn(BaseModel):
    email: str = Field(max_length=255)
    role: Role = "viewer"


class RoleIn(BaseModel):
    role: Role


class ChangePasswordIn(BaseModel):
    current_password: str = Field(max_length=128)
    new_password: str = Field(min_length=12, max_length=128)


class ProjectIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=500)


class AssetProjectIn(BaseModel):
    project_id: int | None = None


class MfaCodeIn(BaseModel):
    code: str = Field(min_length=6, max_length=32)


class MfaDisableIn(BaseModel):
    password: str = Field(max_length=128)
    code: str = Field(min_length=6, max_length=32)
