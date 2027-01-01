from pathlib import Path
from urllib.parse import quote, urlparse

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]
BACKEND_ROOT = Path(__file__).resolve().parents[2]

_VALID_ENVIRONMENTS = {"development", "staging", "production", "test"}

#: Passwords that appear in templates, tutorials and breach lists. Refused for
#: the seeded superuser, where the value is the only thing standing between an
#: unauthenticated caller and the admin API.
_PLACEHOLDER_PASSWORDS = {
    "change_me",
    "changeme",
    "changeit",
    "password",
    "admin",
    "secret",
    "replace_me",
    "replaceme",
    "placeholder",
    "todo",
    "admin123",
    "password123",
    "letmein",
}

_MIN_SUPERUSER_PASSWORD_LENGTH = 12


def validate_superuser_password(password: str) -> None:
    """Reject placeholder or trivially short administrator passwords."""
    value = (password or "").strip()
    if not value:
        raise RuntimeError("SUPERUSER_PASSWORD must be set.")
    if value.lower() in _PLACEHOLDER_PASSWORDS:
        raise RuntimeError(
            "SUPERUSER_PASSWORD is a placeholder value. It would seed an "
            "administrator account reachable with a password published in "
            "the template. Set a real one."
        )
    if len(value) < _MIN_SUPERUSER_PASSWORD_LENGTH:
        raise RuntimeError(
            f"SUPERUSER_PASSWORD must be at least "
            f"{_MIN_SUPERUSER_PASSWORD_LENGTH} characters."
        )

#: Values shipped in templates or commonly pasted into deployments. They pass
#: the length check, so the production validator has to refuse them by value.
_PLACEHOLDER_SECRETS = {
    "replace_with_at_least_32_random_characters",
    "replace_me",
    "replaceme",
    "change_me",
    "changeme",
    "changeit",
    "placeholder",
    "todo",
    "secret",
    "password",
}

_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


def _split_origins(raw: str) -> list[str]:
    """Split a comma-separated origin list the way main.py normalises it."""
    origins: list[str] = []
    for item in (raw or "").split(","):
        clean = item.strip().rstrip("/")
        if clean and clean not in origins:
            origins.append(clean)
    return origins


def _normalize_smtp_host(value: str) -> str:
    host = (value or "").strip()
    if not host:
        return host
    parsed = urlparse(host)
    if parsed.scheme:
        return parsed.hostname or host
    return host


def _resolve_path(value: str, fallback: str) -> str:
    raw = (value or "").strip() or fallback
    path = Path(raw)
    if not path.is_absolute():
        path = (BACKEND_ROOT / path).resolve()
    return str(path)


def _normalize_database_url(value: str) -> str:
    raw = (value or "").strip()
    if not raw.startswith("sqlite:///"):
        return raw

    sqlite_path = raw[len("sqlite:///") :]
    if not sqlite_path or sqlite_path == ":memory:":
        return raw

    candidate = Path(sqlite_path)
    if not candidate.is_absolute():
        candidate = (BACKEND_ROOT / candidate).resolve()

    return f"sqlite:///{candidate.as_posix()}"


class AppSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(PROJECT_ROOT / ".env", BACKEND_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Core
    DATABASE_URL_ASYNC: str = ""
    DATABASE_URL_SYNC: str = ""
    SECRET_KEY: str = ""
    DB_POOL_SIZE: int = 10
    DB_MAX_OVERFLOW: int = 20
    DB_POOL_TIMEOUT: int = 30
    DB_POOL_RECYCLE: int = 1800

    # Logging/Audit
    LOG_LEVEL: str = "INFO"
    LOG_DIR: str = "logs"
    LOG_FILE_PATH: str = ""
    LOG_MAX_BYTES: int = 10 * 1024 * 1024
    LOG_BACKUP_COUNT: int = 5
    AUDIT_ENABLED: bool = True
    ALERT_LOGIN_FAILURE_THRESHOLD: int = 5
    ALERT_ACCESS_DENIED_THRESHOLD: int = 10
    ALERT_LOOKBACK_MINUTES: int = 15
    ALERT_DEDUP_MINUTES: int = 15

    # Redis
    REDIS_HOST: str = "localhost"
    REDIS_PORT: int = 6379
    REDIS_PASSWORD: str | None = None
    REDIS_DB: int = 0
    REDIS_USERNAME: str | None = None

    # Reverse proxy
    # X-Forwarded-For / X-Real-IP are attacker-controlled unless a trusted proxy
    # overwrites them. Only enable this when a proxy you control sits in front of
    # the app AND strips these headers from inbound client requests; otherwise the
    # client can spoof a fresh IP per request to bypass every IP rate limit
    # (including the login brute-force limiter).
    # This is the single switch: docker-entrypoint.sh derives uvicorn's
    # --proxy-headers flag from it, so the server and application layers cannot
    # disagree. The application also checks the connecting peer against
    # FORWARDED_ALLOW_IPS before reading forwarded headers, so a direct client
    # cannot spoof an address even when trust is enabled for the proxy.
    # See docs/adr/0015-proxy-header-trust-is-decided-in-one-place.md.
    TRUST_PROXY_HEADERS: bool = False
    FORWARDED_ALLOW_IPS: str = "127.0.0.1"

    # Deployment
    ENVIRONMENT: str = "development"
    SERVE_API_DOCS: bool | None = None

    @property
    def is_production(self) -> bool:
        return self.ENVIRONMENT == "production"

    @property
    def api_docs_enabled(self) -> bool:
        """Whether /docs, /redoc and /openapi.json are served.

        Always off in production so the full route surface is not published;
        no environment variable can turn it back on there. Outside production
        an explicit SERVE_API_DOCS overrides the default, which keeps local
        development and tests able to toggle the docs surface.
        """
        if self.is_production:
            return False
        if self.SERVE_API_DOCS is not None:
            return self.SERVE_API_DOCS
        return True

    @property
    def REDIS_URL(self) -> str:
        host = (self.REDIS_HOST or "localhost").strip()
        if host.startswith(("redis://", "rediss://")):
            return host

        auth = ""
        username = (self.REDIS_USERNAME or "").strip()
        password = (self.REDIS_PASSWORD or "").strip()

        if username and password:
            auth = f"{quote(username)}:{quote(password)}@"
        elif username:
            auth = f"{quote(username)}@"
        elif password:
            auth = f":{quote(password)}@"

        return f"redis://{auth}{host}:{self.REDIS_PORT}/{self.REDIS_DB}"

    # Email
    EMAIL_FROM: str = "no-reply@techpulse.local"
    EMAIL_SUBJECT: str = "Welcome to Tech Pulse"
    SMTP_HOST: str = "mailhog"
    SMTP_PORT: int = 1025
    SMTP_USERNAME: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_USE_TLS: bool = False
    SMTP_USE_SSL: bool = False
    SMTP_VALIDATE_CERTS: bool = True

    # URLs
    BASE_URL: str = "http://127.0.0.1:8000"
    FRONTEND_URL: str = "http://localhost:5173/"
    BACKEND_URL: str = ""

    # Package uploads. The single remaining knob: the local-filesystem storage
    # generation (UPLOAD_ROOT, PACKAGE_STORAGE_BACKEND) and the per-package
    # quota/rate knobs were removed with it -- limits belong to the abuse
    # protection layer and the storage adapter, not to orphaned settings.
    PACKAGE_UPLOAD_MAX_SIZE_BYTES: int = 5 * 1024 * 1024 * 1024
    # S3-compatible artifact storage. The private endpoint is used by the API;
    # the public endpoint is used only when generating browser presigned URLs.
    S3_ENDPOINT_URL: str = "http://localhost:9000"
    S3_PUBLIC_ENDPOINT_URL: str = ""
    S3_ACCESS_KEY_ID: str = ""
    S3_SECRET_ACCESS_KEY: str = ""
    S3_WORKER_ACCESS_KEY_ID: str = ""
    S3_WORKER_SECRET_ACCESS_KEY: str = ""
    S3_BUCKET_QUARANTINE: str = "techpulse-quarantine"
    S3_BUCKET_PUBLISHED: str = "techpulse-published"
    # The scanner's reports bucket: the scanner writes signed report objects,
    # the marketplace reads them with a read-only identity. It belongs to the
    # scanner environment, not the artifact lifecycle — the marketplace never
    # writes to it and the artifact adapter never reads from it.
    S3_BUCKET_REPORTS: str = "techpulse-reports"
    S3_REGION: str = "us-east-1"
    S3_ADDRESSING_STYLE: str = "path"
    S3_VERIFY_TLS: bool = True
    S3_SERVER_SIDE_ENCRYPTION: str | None = None
    S3_CONNECT_TIMEOUT: float = 5.0
    S3_READ_TIMEOUT: float = 60.0
    S3_MAX_ATTEMPTS: int = 4
    S3_MAX_POOL_CONNECTIONS: int = 20
    S3_MULTIPART_THRESHOLD_MB: int = 64
    S3_MULTIPART_CHUNK_MB: int = 16
    S3_TRANSFER_CONCURRENCY: int = 4
    S3_PRESIGN_TTL_SECONDS: int = 120
    S3_AUTO_CREATE_BUCKETS: bool = False
    S3_HOST_PORT: int = 9000
    S3_CONSOLE_HOST_PORT: int = 9001
    # The signed-artifact serving path is not configurable. It was, via
    # STORAGE_DOWNLOAD_PATH, which defaulted to "" and so produced signed URLs of
    # the shape http://host//software/... -- a target no route matched. The route
    # itself is declared in software_router; keeping the two in one place means
    # one constant, SIGNED_DOWNLOAD_ROUTE, instead of an env var that has to be
    # kept in step with the decorator by hand.
    URL_EXPIRY_MAX_SECONDS: int = 900

    # Payments
    PAYMENT_PROVIDER: str = "manual"
    PAYMENT_PROVIDER_PUBLIC_KEY: str = ""
    PAYMENT_PROVIDER_SECRET_KEY: str = ""
    PAYMENT_WEBHOOK_SECRET: str = ""

    # Scanning. The local heuristic malware scanner was removed with the
    # generation-1 storage path: uploads are fail-closed behind the relay
    # scanner, whose configuration follows.
    SCANNER_INTEGRATION_MODE: str = "off"
    SCANNER_ENDPOINT_URL: str = ""
    SCANNER_MTLS_CERT_FILE: str = ""
    SCANNER_MTLS_KEY_FILE: str = ""
    SCANNER_MTLS_CA_FILE: str = ""
    # Path to the Ed25519 PEM public key scanner reports are signed with.
    # Required whenever the relay runs against a real scanner: a report that
    # cannot be verified is not a verdict. Development may opt out of the key
    # only by opting into SCANNER_ALLOW_FAKE.
    SCANNER_REPORT_PUBLIC_KEY: str = ""
    SCANNER_VENDOR: str = "default"
    WORKER_POOL: str = "all"
    RELAY_CHUNK_SIZE_BYTES: int = 4 * 1024 * 1024
    RELAY_LEASE_SECONDS: int = 60
    RELAY_HEARTBEAT_SECONDS: int = 20
    RELAY_MAX_TRANSFER_ATTEMPTS: int = 5
    RELAY_GLOBAL_CAP: int = 10
    RELAY_VENDOR_CAP: int = 5
    RELAY_ADMISSION_TIMEOUT_SECONDS: float = 10.0
    RELAY_TRANSFER_TIMEOUT_SECONDS: float = 900.0
    RELAY_CONTROL_POLL_SECONDS: int = 10
    SCANNER_ALLOW_FAKE: bool = False
    PROMETHEUS_METRICS_ENABLED: bool = True

    # Authentication
    ALGORITHM: str = "HS256"
    LOGIN_TOKEN_EXPIRE_MINUTES: int = 30
    EMAIL_TOKEN_EXPIRE_MINUTES: int = 60
    PASSWORD_RESET_TOKEN_EXPIRE_MINUTES: int = 30
    EMAIL_VERIFY_SECRET: str = ""
    PASSWORD_RESET_SECRET: str = ""
    REFRESH_TOKEN_EXPIRE_DAYS: int = 14
    REFRESH_REQUIRE_SAME_USER_AGENT: bool = True
    REFRESH_REQUIRE_SAME_IP: bool = False

    # Auth abuse protection
    AUTH_LOGIN_RATE_LIMIT: int = 10
    AUTH_LOGIN_WINDOW_SECONDS: int = 60
    AUTH_REFRESH_RATE_LIMIT: int = 30
    AUTH_REFRESH_WINDOW_SECONDS: int = 60
    AUTH_PASSWORD_RESET_REQUEST_RATE_LIMIT: int = 5
    AUTH_PASSWORD_RESET_REQUEST_WINDOW_SECONDS: int = 300
    AUTH_PASSWORD_RESET_CONFIRM_RATE_LIMIT: int = 10
    AUTH_PASSWORD_RESET_CONFIRM_WINDOW_SECONDS: int = 300

    # Compatibility
    EXPOSE_ACCESS_TOKEN_IN_BODY: bool = False

    # AI
    AI_API_KEY: str = ""
    AI_BASE_URL: str = "https://api.openai.com/v1"
    WHISPER_MODEL: str = "whisper-1"
    SUPPORT_CHAT_MODEL: str = "gpt-4o-mini"
    AI_TIMEOUT_SECONDS: float = 8.0
    TRANSCRIPTION_BASE_URL: str = ""

    # Administrator bootstrap defaults for the one-off command
    # `python -m app.infrastructure.scripts.superuser_seeder`. The application
    # lifespan does not seed or update accounts on start-up.
    #
    # There is deliberately no STARTUP_RUN_MIGRATIONS here. Schema changes run
    # as their own one-shot step (the `migrate` service in docker-compose.yml),
    # not from the application lifecycle, so that a restart or a rolling deploy
    # can never run a migration as a side effect of starting a web worker.
    SUPERUSER_SEED_ENABLED: bool = False
    SUPERUSER_FULL_NAME: str = ""
    SUPERUSER_USERNAME: str = ""
    SUPERUSER_EMAIL: str = ""
    SUPERUSER_PASSWORD: str = ""
    SUPERUSER_UPDATE_PASSWORD_ON_STARTUP: bool = False

    # Session cookies
    ACCESS_COOKIE_NAME: str = "tp_access"
    REFRESH_COOKIE_NAME: str = "tp_refresh"
    COOKIE_SECURE: bool = True
    COOKIE_SAMESITE: str = "lax"
    COOKIE_DOMAIN: str | None = None
    ACCESS_COOKIE_PATH: str = "/"
    REFRESH_COOKIE_PATH: str = "/api/v1/auth"

    # Email retry
    EMAIL_RETRY_MAX_ATTEMPTS: int = 4
    EMAIL_RETRY_BASE_DELAY_SECONDS: int = 2
    EMAIL_RETRY_MAX_DELAY_SECONDS: int = 30

    # Email verification recovery loop
    EMAIL_RECOVERY_ENABLED: bool = True
    EMAIL_RECOVERY_INTERVAL_SECONDS: int = 120
    EMAIL_RECOVERY_ELIGIBLE_AGE_SECONDS: int = 120
    EMAIL_RECOVERY_MAX_BATCH_SIZE: int = 100
    EMAIL_RECOVERY_MAX_RETRY_COUNT: int = 20
    EMAIL_RECOVERY_BACKOFF_BASE_SECONDS: int = 120
    EMAIL_RECOVERY_BACKOFF_MAX_SECONDS: int = 3600
    EMAIL_RECOVERY_STARTUP_DELAY_SECONDS: int = 15

    @model_validator(mode="after")
    def normalize_and_validate(self) -> "AppSettings":
        self.ENVIRONMENT = (self.ENVIRONMENT or "development").strip().lower()
        if self.ENVIRONMENT == "dev":
            self.ENVIRONMENT = "development"
        if self.ENVIRONMENT not in _VALID_ENVIRONMENTS:
            raise RuntimeError(
                f"ENVIRONMENT must be one of {sorted(_VALID_ENVIRONMENTS)}."
            )
        self.SCANNER_INTEGRATION_MODE = (
            (self.SCANNER_INTEGRATION_MODE or "off").strip().lower()
        )
        if self.SCANNER_INTEGRATION_MODE not in {"off", "shadow", "enforce"}:
            raise RuntimeError(
                "SCANNER_INTEGRATION_MODE must be one of: off, shadow, enforce."
            )
        if self.SCANNER_INTEGRATION_MODE != "off" and self.ENVIRONMENT not in {
            "development",
            "staging",
        } and not (
            self.is_production
            and self.SCANNER_ENDPOINT_URL
            and self.SCANNER_MTLS_CERT_FILE
            and self.SCANNER_MTLS_KEY_FILE
            and self.SCANNER_MTLS_CA_FILE
        ):
            raise RuntimeError(
                "Scanner integration above off is allowed only in dev or staging."
            )

        # Database URLs
        self.DATABASE_URL_ASYNC = _normalize_database_url(self.DATABASE_URL_ASYNC)
        self.DATABASE_URL_SYNC = _normalize_database_url(self.DATABASE_URL_SYNC)

        # Log management
        self.LOG_LEVEL = (self.LOG_LEVEL or "INFO").upper()
        self.LOG_DIR = _resolve_path(self.LOG_DIR, "logs")
        self.LOG_FILE_PATH = _resolve_path(
            self.LOG_FILE_PATH, str(Path(self.LOG_DIR) / "app.log")
        )

        # Backend URL
        self.BACKEND_URL = (
            self.BACKEND_URL or self.BASE_URL or "http://127.0.0.1:8000"
        ).strip()

        # Payment provider
        self.PAYMENT_PROVIDER = (self.PAYMENT_PROVIDER or "manual").lower()

        # Mail management
        self.SMTP_HOST = _normalize_smtp_host(self.SMTP_HOST)

        # Production cannot opt back into insecure defaults. Local development
        # stays convenient via the http normalization below.
        if self.is_production:
            self.SERVE_API_DOCS = False
            self.SMTP_VALIDATE_CERTS = True

        # Cookie management
        self.COOKIE_SAMESITE = (self.COOKIE_SAMESITE or "lax").lower()
        cookie_domain = (self.COOKIE_DOMAIN or "").strip()
        if cookie_domain.upper() in {"COOKIE_DOMAIN", "NONE", "NULL", ""}:
            cookie_domain = ""
        self.COOKIE_DOMAIN = cookie_domain or None

        is_local_http = (self.BACKEND_URL or "").lower().startswith("http://") or (
            self.FRONTEND_URL or ""
        ).lower().startswith("http://")
        if self.is_production:
            self.COOKIE_SECURE = True
        elif is_local_http:
            self.COOKIE_SECURE = False
        if self.COOKIE_SAMESITE == "none" and not self.COOKIE_SECURE:
            self.COOKIE_SAMESITE = "lax"

        # Password reset secret. The local-development fallback is deliberate so
        # a developer only has to set SECRET_KEY; production must name all three
        # keys explicitly and keep them distinct.
        if not self.is_production:
            self.PASSWORD_RESET_SECRET = (
                (self.PASSWORD_RESET_SECRET or "").strip()
                or self.EMAIL_VERIFY_SECRET
                or self.SECRET_KEY
            )
        else:
            self.PASSWORD_RESET_SECRET = (self.PASSWORD_RESET_SECRET or "").strip()

        if self.PAYMENT_PROVIDER not in {"manual"}:
            raise RuntimeError(
                "PAYMENT_PROVIDER must be 'manual' until a provider adapter is configured."
            )
        if (
            self.SCANNER_INTEGRATION_MODE != "off"
            and self.ENVIRONMENT in {"development", "staging"}
            and not self.SCANNER_ENDPOINT_URL
            and not self.SCANNER_ALLOW_FAKE
        ):
            raise RuntimeError(
                "Scanner shadow/enforce modes cannot start until the pull-based "
                "scanner transport is configured, or SCANNER_ALLOW_FAKE opts the "
                "environment into the deterministic fake scanner for development."
            )
        if (
            self.SCANNER_INTEGRATION_MODE != "off"
            and not self.SCANNER_ALLOW_FAKE
            and not self.SCANNER_REPORT_PUBLIC_KEY.strip()
        ):
            raise RuntimeError(
                "The relay verifies scanner reports against "
                "SCANNER_REPORT_PUBLIC_KEY (the path to the Ed25519 PEM public "
                "key); a report that cannot be verified is not a verdict. "
                "Development may opt out only via SCANNER_ALLOW_FAKE."
            )
        if (
            len(
                {
                    self.S3_BUCKET_QUARANTINE,
                    self.S3_BUCKET_PUBLISHED,
                    self.S3_BUCKET_REPORTS,
                }
            )
            < 3
        ):
            raise RuntimeError(
                "S3 bucket names must be distinct: quarantine, published, and "
                "reports."
            )
        self.WORKER_POOL = (self.WORKER_POOL or "all").strip().lower()
        if self.WORKER_POOL not in {"all", "transfer", "control"}:
            raise RuntimeError("WORKER_POOL must be all, transfer, or control.")
        if self.RELAY_CHUNK_SIZE_BYTES <= 0 or self.RELAY_CHUNK_SIZE_BYTES > 16 * 1024 * 1024:
            raise RuntimeError("RELAY_CHUNK_SIZE_BYTES must be between 1 and 16 MiB.")
        if self.is_production and self.WORKER_POOL == "all":
            raise RuntimeError("WORKER_POOL=all is not allowed in production.")
        if self.is_production and self.SCANNER_INTEGRATION_MODE != "off":
            if not self.SCANNER_ENDPOINT_URL.lower().startswith("https://"):
                raise RuntimeError("Production scanner endpoint must use HTTPS.")
            if not all(
                (self.SCANNER_MTLS_CERT_FILE, self.SCANNER_MTLS_KEY_FILE, self.SCANNER_MTLS_CA_FILE)
            ):
                raise RuntimeError("Production scanner mTLS certificate, key, and CA are required.")
            if self.SCANNER_ALLOW_FAKE or self.SCANNER_VENDOR.lower() in {"fake", "local"}:
                raise RuntimeError("Fake/local scanners are forbidden in production.")
            if (
                self.S3_ACCESS_KEY_ID
                and self.S3_ACCESS_KEY_ID == self.S3_WORKER_ACCESS_KEY_ID
            ) or (
                self.S3_SECRET_ACCESS_KEY
                and self.S3_SECRET_ACCESS_KEY == self.S3_WORKER_SECRET_ACCESS_KEY
            ):
                raise RuntimeError("API and worker storage credentials must differ.")
        if self.COOKIE_SAMESITE not in {"lax", "strict", "none"}:
            raise RuntimeError("COOKIE_SAMESITE must be one of: lax, strict, none.")
        if self.COOKIE_SAMESITE == "none" and not self.COOKIE_SECURE:
            raise RuntimeError("COOKIE_SAMESITE='none' requires COOKIE_SECURE=True.")
        return self

    def validate_security(self) -> None:
        _assert_min_secret("SECRET_KEY", self.SECRET_KEY or "")
        _assert_min_secret("EMAIL_VERIFY_SECRET", self.EMAIL_VERIFY_SECRET or "")
        _assert_min_secret("PASSWORD_RESET_SECRET", self.PASSWORD_RESET_SECRET or "")
        if self.is_production:
            self._validate_production_secrets()
            self._validate_infra_secrets()
        self._validate_superuser_credentials()
        self._validate_production_cors()

    def _validate_production_secrets(self) -> None:
        """Refuse published template values and one key reused for all tokens."""
        named_secrets = {
            "SECRET_KEY": (self.SECRET_KEY or "").strip(),
            "EMAIL_VERIFY_SECRET": (self.EMAIL_VERIFY_SECRET or "").strip(),
            "PASSWORD_RESET_SECRET": (self.PASSWORD_RESET_SECRET or "").strip(),
        }
        for name, value in named_secrets.items():
            if value.lower() in _PLACEHOLDER_SECRETS:
                raise RuntimeError(
                    f"{name} is a placeholder value from the template. Generate "
                    f"a unique random secret for production."
                )
        if len(set(named_secrets.values())) != len(named_secrets):
            raise RuntimeError(
                "SECRET_KEY, EMAIL_VERIFY_SECRET, and PASSWORD_RESET_SECRET must "
                "be distinct in production so one leaked key cannot sign every "
                "token type."
            )

    def _validate_production_cors(self) -> None:
        """A production deployment must name a real frontend origin.

        FRONTEND_URL defaults to a loopback address, and it seeds an
        ``allow_credentials=True`` CORS allowlist. Left at the default in
        production, any page a developer happens to have open on their own
        machine could make authenticated cross-origin calls. A browser only
        ever sends the origin the user actually navigated to, so a real
        deployment can always name its real frontend here.
        """
        if not self.is_production:
            return

        for origin in _split_origins(self.FRONTEND_URL):
            host = (urlparse(origin).hostname or "").strip().lower()
            if host in _LOOPBACK_HOSTS:
                raise RuntimeError(
                    f"FRONTEND_URL is {origin!r}, a loopback origin, while "
                    f"ENVIRONMENT=production. CORS is credentialed, so this "
                    f"would let any page on a developer's machine make "
                    f"authenticated calls. Set FRONTEND_URL to the public "
                    f"frontend origin."
                )

    def _validate_infra_secrets(self) -> None:
        """Refuse template placeholder or default values for infra credentials.

        In production, the database, Redis, and object storage credentials
        must not be placeholder values from the template (e.g., 'postgres',
        'change_this_redis_password', 'techpulse-dev-secret').
        """
        _INFRA_PLACEHOLDERS = {
            "postgres",
            "change_this_redis_password",
            "techpulse-dev-secret",
            "change_me",
            "changeit",
            "replace_me",
            "replaceme",
            "placeholder",
            "todo",
            "secret",
            "password",
        }

        # Check DATABASE_URL for placeholder passwords
        for url_name, url in [("DATABASE_URL_ASYNC", self.DATABASE_URL_ASYNC), ("DATABASE_URL_SYNC", self.DATABASE_URL_SYNC)]:
            if not url:
                continue
            # Extract password from URL (format: postgresql://user:pass@host:port/db)
            import re
            match = re.search(r'://[^:]+:([^@]+)@', url)
            if match:
                password = match.group(1)
                if password.lower() in _INFRA_PLACEHOLDERS:
                    raise RuntimeError(
                        f"{url_name} contains a placeholder password '{password}' from the template. "
                        f"Generate a unique random password for production."
                    )

        # Check Redis password
        redis_pass = (self.REDIS_PASSWORD or "").strip()
        if redis_pass.lower() in _INFRA_PLACEHOLDERS:
            raise RuntimeError(
                "REDIS_PASSWORD is a placeholder value from the template. Generate "
                "a unique random password for production."
            )

        # Check S3 credentials
        s3_keys = {
            "S3_ACCESS_KEY_ID": (self.S3_ACCESS_KEY_ID or "").strip(),
            "S3_SECRET_ACCESS_KEY": (self.S3_SECRET_ACCESS_KEY or "").strip(),
            "S3_WORKER_ACCESS_KEY_ID": (self.S3_WORKER_ACCESS_KEY_ID or "").strip(),
            "S3_WORKER_SECRET_ACCESS_KEY": (self.S3_WORKER_SECRET_ACCESS_KEY or "").strip(),
        }
        for name, value in s3_keys.items():
            if value.lower() in _INFRA_PLACEHOLDERS:
                raise RuntimeError(
                    f"{name} is a placeholder value from the template. Generate "
                    f"a unique random secret for production."
                )

        # API and worker storage credentials must differ
        if (
            s3_keys["S3_ACCESS_KEY_ID"]
            and s3_keys["S3_ACCESS_KEY_ID"] == s3_keys["S3_WORKER_ACCESS_KEY_ID"]
        ) or (
            s3_keys["S3_SECRET_ACCESS_KEY"]
            and s3_keys["S3_SECRET_ACCESS_KEY"] == s3_keys["S3_WORKER_SECRET_ACCESS_KEY"]
        ):
            raise RuntimeError(
                "API and worker storage credentials must differ."
            )

    def _validate_superuser_credentials(self) -> None:
        """Refuse to seed an admin from a template or trivially weak password.

        Checked at start-up rather than at import so a stray value cannot take
        the whole test collection down, but before anything is seeded. A
        seeded superuser is an unauthenticated path to full administrative
        access, and ``.env.example`` used to ship a working pair
        (``SUPERUSER_SEED_ENABLED=true`` with ``SUPERUSER_PASSWORD=change_me``)
        that nothing rejected.
        """
        if not self.SUPERUSER_SEED_ENABLED:
            return

        password = (self.SUPERUSER_PASSWORD or "").strip()
        if not password:
            # The one-off bootstrap command reports this itself.
            return

        validate_superuser_password(password)


settings = AppSettings()


def _assert_min_secret(name: str, value: str, min_len: int = 32) -> None:
    if not value or len(value.strip()) < min_len:
        raise RuntimeError(
            f"{name} must be set and at least {min_len} characters long."
        )
