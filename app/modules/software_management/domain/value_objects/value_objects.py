import re
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from app.exceptions.exceptions import InvalidCurrencyError, InvalidMoneyError
from app.modules.shared.enums import SoftwareStatus, SoftwareVisibility
from app.modules.software_management.domain.exceptions import InvalidSemVerError

_SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")


@dataclass(frozen=True, slots=True)
class SemVer:
    major: int
    minor: int
    patch: int

    @classmethod
    def parse(cls, raw: str) -> "SemVer":
        match = _SEMVER_RE.match((raw or "").strip())
        if not match:
            raise InvalidSemVerError(f"Invalid semantic version: {raw}")
        major, minor, patch = (int(part) for part in match.groups())
        return cls(major=major, minor=minor, patch=patch)

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"


# Minimal representation of a software card for listing purposes
@dataclass(frozen=True, slots=True)
class SoftwareCard:
    id: UUID
    name: str
    description: str

    price_cents: int | None
    currency: str | None

    latest_version: str | None
    created_at: datetime


@dataclass(frozen=True, slots=True)
class OwnedSoftwareCard:
    id: str
    name: str
    description: str | None

    visibility: SoftwareVisibility
    status: SoftwareStatus | None = None

    latest_version: str | None = None

    price_cents: int | None = None
    currency: str | None = None

    updated_at: datetime | None = None
    created_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class ArtifactBrowserItem:
    """Read projection used by the artifact browser, not an ORM row.

    ``version_status`` and ``scan_completed_at`` are carried for readers that
    render scan outcomes (the security context's scan views); the workspace
    artifact list does not display them.
    """

    artifact_id: UUID
    software_id: UUID
    software_name: str
    version_id: UUID
    version: str
    filename: str
    size_bytes: int
    sha256: str
    content_type: str | None
    status: str
    scan_status: str
    quarantine_reason: str | None
    version_status: str
    scan_completed_at: datetime | None
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class Currency:
    """Immutable ISO 4217 currency code value object."""

    code: str
    _SUPPORTED: frozenset[str] = frozenset({"USD", "KES", "EUR"})

    def __post_init__(self) -> None:
        code = self.code.strip().upper()
        if len(code) != 3 or not code.isalpha():
            raise InvalidCurrencyError(
                "Currency code must contain exactly three alphabetic characters."
            )
        if code not in self._SUPPORTED:
            raise InvalidCurrencyError(f"Unsupported currency '{code}'.")
        object.__setattr__(self, "code", code)

    def __str__(self) -> str:
        return self.code

    def __repr__(self) -> str:
        return f"Currency('{self.code}')"


@dataclass(frozen=True, slots=True)
class Money:
    amount_cents: int
    currency: Currency

    def __post_init__(self) -> None:
        if self.amount_cents < 0:
            raise InvalidMoneyError("Amount cannot be negative.")

    def __composite_values__(self):
        return (self.amount_cents, self.currency)
