from dataclasses import dataclass

from app.core.config import settings
from app.infrastructure.storage.hmac_download_signer import (
    DownloadUrlSignerSettings,
    HmacDownloadUrlSigner,
)
from app.infrastructure.storage.s3_storage import (
    S3ArtifactPromoter,
    S3PublishedStore,
    S3QuarantineStore,
    S3Storage,
    S3StorageConfig,
)


# Mail management configuration
@dataclass(frozen=True)
class MailConfig:
    MAIL_USERNAME: str
    MAIL_PASSWORD: str
    MAIL_FROM: str
    MAIL_PORT: int
    MAIL_SERVER: str
    MAIL_STARTTLS: bool
    MAIL_SSL_TLS: bool
    USE_CREDENTIALS: bool
    VALIDATE_CERTS: bool


# Mail configuration
mail_config = MailConfig(
    MAIL_USERNAME=settings.SMTP_USERNAME,
    MAIL_PASSWORD=settings.SMTP_PASSWORD,
    MAIL_FROM=settings.EMAIL_FROM,
    MAIL_PORT=settings.SMTP_PORT,
    MAIL_SERVER=settings.SMTP_HOST,
    MAIL_STARTTLS=settings.SMTP_USE_TLS,
    MAIL_SSL_TLS=settings.SMTP_USE_SSL,
    USE_CREDENTIALS=bool(settings.SMTP_USERNAME and settings.SMTP_PASSWORD),
    VALIDATE_CERTS=settings.SMTP_VALIDATE_CERTS,
)

# DownloadUrlSignerSettings lives beside the adapter it configures, in
# app.infrastructure.storage.hmac_download_signer, so the adapter's own
# annotations resolve without importing the composition root.
signer_settings = DownloadUrlSignerSettings(
    backend_url=settings.BACKEND_URL,
    signing_secret=settings.SECRET_KEY,
    default_expiry_seconds=settings.URL_EXPIRY_MAX_SECONDS,
)

# Artifact storage is S3-compatible object storage (RustFS in development,
# managed S3 in production), built once at import. The single adapter is
# exposed through the three split ports the application services depend on --
# quarantine for uploads, published for downloads, promoter for the verified
# Safe-verdict move between them -- so no service can reach across an area
# boundary by accident. There is deliberately no backend switch: the local
# filesystem generation was removed, and every environment runs against an
# S3-compatible endpoint.
storage_backend = S3Storage(S3StorageConfig.from_settings(settings))
quarantine_store = S3QuarantineStore(storage_backend)
published_store = S3PublishedStore(storage_backend)
artifact_promoter = S3ArtifactPromoter(storage_backend)
signer = HmacDownloadUrlSigner(settings=signer_settings)
