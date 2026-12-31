from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, Field
from app.modules.software_management.domain.value_objects import SemVer
from app.modules.shared.enums import VersionStatus


class SoftwareCreate(BaseModel):
    name: str = Field(min_length=1, max_length=150)
    description: str = Field(min_length=1)
    visibility: str = "public"


class SoftwareVersionCreate(BaseModel):
    number: str = Field(min_length=5, max_length=64)
    release_notes: str = ""


class SoftwareRead(BaseModel):
    id: str
    name: str
    description: str
    owner_id: int
    is_public: bool
    price_cents: int = 0
    currency: str = "USD"
    viewer_has_access: bool = False
    category: str
    latest_version: str | None
    download_count: int
    created_at: str
    updated_at: str


class SoftwareVersionRead(BaseModel):
    id: UUID
    software_id: UUID
    version: SemVer
    status: VersionStatus
    download_count: int
    release_notes: str

    created_at: datetime
    published_at: datetime | None

    artifacts: list["ArtifactResponse"] = Field(default_factory=list)
    

    model_config = {
        "use_enum_values": True,
        "from_attributes": True
    }


class ArtifactResponse(BaseModel):
    id: UUID
    filename: str
    size_bytes: int
    sha256: str
    content_type: str | None = None
    status: str | None = None
    status_message: str | None = None

    model_config = {
        "from_attributes": True,
    }


class ArtifactBrowserResponse(ArtifactResponse):
    artifact_id: UUID
    software_id: UUID
    software_name: str
    version_id: UUID
    version: SemVer
    file_name: str
    scan_status: str
    # quarantine_reason is deliberately absent: the artifact routes do not
    # carry quarantine, vendor or error detail. Scan outcomes reach clients as
    # the security views' decided display states, not as raw internals.
    created_at: datetime
    updated_at: datetime


class SoftwareUploadResponse(BaseModel):
    software_id: str
    version_id: str
    version: str
    artifacts: list[ArtifactResponse] = Field(default_factory=list)


class SoftwarePricingUpdate(BaseModel):
    price_cents: int = Field(ge=0, le=10_000_000)
    currency: str = Field(default="USD", min_length=3, max_length=3)


class SoftwareCheckoutRead(BaseModel):
    id: str
    software_id: str
    buyer_id: int
    owner_id: int
    amount_cents: int
    currency: str
    status: str
    provider: str
    provider_reference: str | None = None
    client_secret: str | None = None
    checkout_url: str | None = None
    created_at: str
    completed_at: str | None = None


class SoftwareSummary(BaseModel):
    total_packages: int
    total_versions: int
    published_versions: int
    total_downloads: int
