from enum import auto, StrEnum

# Gender Enum
class GenderEnum(StrEnum):
    MALE = "MALE"
    FEMALE = "FEMALE"
    NON_BINARY = "NON_BINARY"
    PREFER_NOT_TO_SAY = "PREFER_NOT_TO_SAY"


class UserStatus(StrEnum):
    UNAPPROVED = "UNAPPROVED"
    VERIFIED = "VERIFIED"
    SUSPENDED = "SUSPENDED"  


class RoleEnum(StrEnum): 
    ADMIN = "ADMIN"
    USER = "USER"


class AppState(StrEnum):
    BOOTING = auto()
    CONFIG_VALIDATED = auto()
    DB_MIGRATIONS_RUNNING = auto()
    DB_READY = auto()
    SEEDING_STARTED = auto()
    SEEDING_COMPLETE = auto()
    SERVICES_READY = auto()
    RUNNING = auto()
    FAILED = auto()


class AuditEventType(StrEnum):
    LOGIN_FAILED = "auth.login.failed"
    ACCESS_DENIED = "auth.access.denied"


class AlertRuleCode(StrEnum):
    AUTH_BRUTE_FORCE_IP = "AUTH_BRUTE_FORCE_IP"
    EXCESSIVE_FORBIDDEN_REQUESTS = "EXCESSIVE_FORBIDDEN_REQUESTS"


class AlertSeverity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class CookieConsent(StrEnum):
    ACCEPTED = "accepted"
    DECLINED = "declined"


class SoftwareVisibility(StrEnum):
    PUBLIC = "public"
    PRIVATE = "private"


class KnownCategorySlug(StrEnum):
    DEV_TOOLS = "dev-tools"
    PRODUCTIVITY = "productivity"
    DESIGN = "design"
    EDUCATION = "education"
    ENTERTAINMENT = "entertainment"
    FINANCE = "finance"
    HEALTH_FITNESS = "health-fitness"
    LIFESTYLE = "lifestyle"
    NEWS = "news"
    SOCIAL_MEDIA = "social-media"
    UTILITIES = "utilities"


class PurchaseStatus(StrEnum):
    ACTIVE = "active"
    REVOKED = "revoked"
    REFUNDED = "refunded"
    CANCELED = "canceled"


class PaymentStatus(StrEnum):
    PENDING = "PENDING"
    PROCESSING = "PROCESSING"
    COMPLETED = "COMPLETED"
    
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    REFUNDED = "REFUNDED"


class SoftwareStatus(StrEnum):
    DRAFT = "draft"
    ACTIVE = "active"
    SUSPENDED = "suspended"
    ARCHIVED = "archived"
    DELETED = "deleted"


class VersionStatus(StrEnum):
    DRAFT = "draft"
    PUBLISHED = "published"
    DEPRECATED = "deprecated"
    REVOKED = "revoked" 
    ARCHIVED = "archived"
    DELETED = "deleted"
    

class ArtifactStatus(StrEnum):
    UPLOADING = "uploading"
    ACTIVE = "active"
    DELETED = "deleted"
    QUARANTINED = "quarantined"
    SCAN_PENDING = "scan_pending"
    SCANNING = "scanning"
    SCAN_FAILED = "scan_failed"
    BLOCKED_SUSPICIOUS = "blocked_suspicious"
    REJECTED_MALICIOUS = "rejected_malicious"


class AccessType(StrEnum):
    FREE = "free"
    PURCHASE_REQUIRED = "purchase_required"
    OWNER_ONLY = "owner_only"


# Backwards-compatible alias used by older persistence layers.
AccessPolicy = AccessType


class PaymentProvider(StrEnum):
    MPESA = "mpesa"
    STRIPE = "stripe"
    PAYPAL = "paypal"

class PaymentResourceType(StrEnum):
    SOFTWARE = "software"
    SUBSCRIPTION = "subscription"
    LICENCE = "licence" 


# PROJECT ENUM
class ProjectVisibility(StrEnum):
    """Represents who can discover a project.

       `PUBLIC:` 
          - Everyone can view the project.
       `PRIVATE:`
          - Only the creator can view the project.

        NOTES:
          - If the creator chooses private, then all contents published in the project will be private.
          - `PRIVATE` is usefull when work is in progress and not ready for publication.
          
    """
    PUBLIC = "public"
    PRIVATE = "private"

    @property
    def is_public(self) -> bool:
        return self is ProjectVisibility.PUBLIC

    @property
    def is_private(self) -> bool:
        return self is ProjectVisibility.PRIVATE
    

class ProjectStatus(StrEnum):
    """Represents the lifecycle state of the object.

       `ACTIVE:`
         - The project is operational and can accept new software.
       `ARCHIVED:`
         - The project is read-only and can not accept new software.
       `DELETED:`
         - The project has been soft deleted and is no longer modifiable.
    """
    ACTIVE = "active"
    ARCHIVED = "archived"
    DELETED = "deleted"

    @property
    def can_archive(self) -> bool:
        return self is ProjectStatus.ACTIVE
