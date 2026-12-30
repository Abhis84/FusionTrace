from datetime import datetime
from pydantic import BaseModel, ConfigDict, EmailStr, Field


class RegisterInput(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=1, max_length=160)
    password: str = Field(min_length=12, max_length=256)


class LoginInput(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


class ProfileUpdateInput(BaseModel):
    full_name: str = Field(min_length=1, max_length=160)


class PasswordChangeInput(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)


class UserOutput(BaseModel):
    id: str
    email: str
    full_name: str
    role: str
    is_active: bool

    model_config = ConfigDict(from_attributes=True)


class TokenOutput(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOutput


class CaseCreate(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=10000)
    status: str = "New"
    priority: str = "Medium"
    incident_date: datetime | None = None


class CaseUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=10000)
    status: str | None = None
    priority: str | None = None
    incident_date: datetime | None = None


class CaseMemberOutput(BaseModel):
    user_id: str
    full_name: str
    email: str
    member_role: str
    assigned_at: datetime


class CaseNoteInput(BaseModel):
    body: str = Field(min_length=1, max_length=10000)


class CaseNoteOutput(BaseModel):
    id: str
    author_id: str
    author_name: str
    body: str
    created_at: datetime


class CaseOutput(BaseModel):
    id: str
    case_number: str
    title: str
    description: str
    status: str
    priority: str
    incident_date: datetime | None
    created_at: datetime
    updated_at: datetime
    created_by: str
    creator_name: str
    members: list[CaseMemberOutput] = Field(default_factory=list)
    notes: list[CaseNoteOutput] = Field(default_factory=list)


class CaseListItem(BaseModel):
    id: str
    case_number: str
    title: str
    description: str
    status: str
    priority: str
    incident_date: datetime | None
    created_at: datetime
    updated_at: datetime
    created_by: str
    creator_name: str
    member_count: int


class AssignUserInput(BaseModel):
    user_id: str
    member_role: str = Field(default="investigator", pattern="^(investigator|reviewer)$")


class EvidenceTransferInput(BaseModel):
    recipient: str = Field(min_length=1, max_length=200)
    reason: str = Field(default="", max_length=1000)


class AnalysisRequestInput(BaseModel):
    evidence_id: str = Field(min_length=1, max_length=64)
    parameters: dict = Field(default_factory=dict)


class MLTrainInput(BaseModel):
    model_type: str = Field(pattern="^(isolation_forest|random_forest|xgboost)$")
    dataset_name: str = Field(default="synthetic_forensics_v1", max_length=120)
    hyperparameters: dict = Field(default_factory=dict)
    custom_rows: list[dict] | None = None
    seed: int = Field(default=42, ge=0, le=999999)
    n_samples: int = Field(default=600, ge=60, le=5000)


class MLPredictCustomInput(BaseModel):
    model_id: str | None = None
    model_type: str | None = Field(default=None, pattern="^(isolation_forest|random_forest|xgboost)$")
    features: dict[str, float | int | None]


class CopilotQueryInput(BaseModel):
    query: str = Field(min_length=2, max_length=2000)
    external_consent: bool = False


class ReportCreateInput(BaseModel):
    title: str | None = Field(default=None, max_length=240)


class DashboardOutput(BaseModel):
    total_investigations: int
    active_cases: int
    evidence_files: int
    verified_evidence: int
    extracted_artifacts: int | None
    suspicious_findings: int | None
    correlated_artifacts: int | None
    reports_generated: int | None
    cases_by_status: dict[str, int]
