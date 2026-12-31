import asyncio
import hashlib
import logging
import secrets
from datetime import UTC, datetime, timedelta

from app.exceptions.exceptions import DomainError, NotFoundError, UnauthorizedError
from app.modules.authentication.domain.ports.email_queue import (
    AuthenticationEmailQueue,
)
from app.modules.authentication.domain.ports.unit_of_work import (
    AuthenticationUnitOfWork,
)
from app.modules.security.abuse_protection import AbuseProtection
from app.modules.security.password_manager import hash_password, verify_password
from app.modules.security.token_manager import (
    TokenManager,
    decode_email_verification_token,
    decode_password_reset_token,
)
from app.modules.shared.enums import UserStatus
from app.modules.user.application.services.rules import validate_password_strength

# Set up logging
logger = logging.getLogger(__name__)

# A real Argon2 hash of a random secret, used to spend the same amount of CPU on
# an unknown username as on a known one. Without it, login answered in ~0.4ms for
# a missing user and ~280ms for a real one, which enumerates accounts.
_DUMMY_PASSWORD_HASH: str | None = None

# One response for every unthrottled reset request, whether the account exists
# or not, so the endpoint cannot be used to enumerate accounts.
_PASSWORD_RESET_GENERIC_RESPONSE = (
    "If the e-mail is registered, you will receive a reset link."
)


def _dummy_password_hash() -> str:
    """Lazily compute (once) a throwaway hash for constant-time login."""
    global _DUMMY_PASSWORD_HASH
    if _DUMMY_PASSWORD_HASH is None:
        _DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(32))
    return _DUMMY_PASSWORD_HASH


class AuthService:
    def __init__(
        self,
        uow: AuthenticationUnitOfWork,
        abuse_protection: AbuseProtection,
        email_queue: AuthenticationEmailQueue,
        refresh_token_expire_days: int,
    ):
        self.uow = uow  # Context manager
        self._abuse = abuse_protection
        self._tokens = TokenManager(abuse_protection=abuse_protection)
        self._email_queue = email_queue
        # Read from settings at the composition root and passed in as a value:
        # the use case must not reach for the environment (R4).
        self._refresh_token_expire_days = refresh_token_expire_days

    # Login API
    async def login(
        self, username: str, password: str, ip: str, user_agent: str | None = None
    ):
        """Rate limited login API.

        The session is created first so the access token can be bound to its
        ``sid``; that is what lets a later logout invalidate the access token.
        """
        await self._abuse.guard_login(ip, username)
        user = await self._authenticate(username, password)
        refresh_token, session = await self.create_session(
            user_id=str(user.id),
            user_agent=user_agent,
            ip_address=ip,
        )
        access_token = self._access_token_for(user, session.id)
        return user, access_token, refresh_token

    def _access_token_for(self, user, session_id: int) -> str:
        return self._tokens.create_login_token(
            data={"sub": str(user.id), "sid": session_id}
        )

    # Authenticate user and return a user and a token
    async def _authenticate(self, username: str, password: str):
        # Normalize username and check if the user actually passes it. The same with password.
        normalized_username = (username or "").strip()
        if not normalized_username:
            raise UnauthorizedError("Username is required")
        if not isinstance(password, str) or password == "":
            raise UnauthorizedError("Password is required")

        try:
            async with self.uow:
                # Fetch user and perform security checks
                user = await self.uow.user_repo.get_user_by_username(
                    normalized_username
                )

                # Always run Argon2, even when the username is unknown, so the
                # response time does not disclose whether the account exists.
                stored_hash = user.password_hash if user else _dummy_password_hash()
                verified_hash = await asyncio.to_thread(
                    verify_password, stored_hash, password
                )

                if not user or not verified_hash:
                    raise DomainError("Invalid username or password")

                if user.status != UserStatus.VERIFIED:
                    # Deliberately masked below into the generic error: revealing
                    # "exists but unverified" would confirm the account exists.
                    raise DomainError("Email not approved")

                # Opportunistically upgrade hash parameters on successful login.
                if user.apply_verified_password_hash(verified_hash):
                    await self.uow.user_repo.save(user)
        except DomainError:
            raise UnauthorizedError("Invalid username or password")
        return user

    # Verify user account by email
    async def verify_user_account(self, token: str):
        """Verify user account."""
        # Get user from email token, raise UnauthorizedError if no user is found
        user = decode_email_verification_token(token=token)
        if not user:
            raise UnauthorizedError("Invalid token.")
        if not await self._tokens.consume_email_verification_token(
            token=token, exp=user["exp"]
        ):
            raise UnauthorizedError("Verification link has already been used.")
        async with self.uow:
            # Fetch a user from db
            user_acc = await self.uow.user_repo.get_user_by_id(user["user_id"])
            if not user_acc:
                raise UnauthorizedError("No account associated with this user.")
            # Mark account as verified
            user_acc.verify()
            await self.uow.user_repo.save(user_acc)

    # Enqueue a verification email
    async def enqueue_verification_email(self, payload) -> None:
        """Enqueue verification email."""
        try:
            token = self._tokens.create_email_verification_token(payload.id)
            # The token is a bearer credential: it goes to the queue, never to
            # the log. (A debug print here once did exactly that.)
            await self._email_queue.enqueue_verification_email(
                token=token,
                email=payload.email,
                name=payload.full_name,
            )
            logger.info("[registration] Verification Email enqueued.")
        except DomainError as e:
            raise e

    # Create session and apply rate limiting
    async def create_session(
        self, user_id: str, user_agent: str | None, ip_address: str | None
    ):
        """Create session and apply rate limit."""
        await self._abuse.guard_session_refresh(ip=ip_address)
        refresh_token, session = await self._create_session(
            user_id, user_agent, ip_address
        )
        return refresh_token, session

    # Create a user session
    async def _create_session(
        self, user_id: str, user_agent: str | None, ip_address: str | None
    ):
        refresh_token = secrets.token_urlsafe(32)
        refresh_hash = self._hash_refresh_token(refresh_token)
        expires_at = datetime.now(UTC) + timedelta(
            days=self._refresh_token_expire_days
        )

        async with self.uow:
            # The repository builds the entity: this context drives the user
            # context's session port but may not import its entity (R2).
            session = await self.uow.session_repo.open_session(
                user_id=user_id,
                refresh_token_hash=refresh_hash,
                expires_at=expires_at,
                user_agent=user_agent,
                ip_address=ip_address,
            )
        return refresh_token, session

    # Request password reset and apply rate limiting.
    async def request_password_reset(self, email: str, ip_address: str) -> str:
        """Request password reset and apply IP and inbox rate limits."""
        normalized_email = (email or "").strip().lower()
        await self._abuse.guard_password_reset(
            ip=ip_address, email=normalized_email
        )
        return await self._request_password_reset(email=normalized_email)

    # Request password reset
    async def _request_password_reset(self, email: str) -> str:
        # Intentional generic response to avoid account enumeration.
        normalized_email = (email or "").strip().lower()
        if not normalized_email:
            return _PASSWORD_RESET_GENERIC_RESPONSE

        # Placeholder for future email validity integration.
        if not self._is_email_valid_for_delivery(normalized_email):
            return _PASSWORD_RESET_GENERIC_RESPONSE

        async with self.uow.read_only():
            user = await self.uow.user_repo.get_user_by_email(normalized_email)
        if not user:
            return _PASSWORD_RESET_GENERIC_RESPONSE

        # Create a password reset token
        token = self._tokens.create_password_reset_token(user.id)
        await self._email_queue.enqueue_password_reset_email(
            token=token,
            email=user.email,
            name=user.full_name,
        )
        logger.info("[password reset] Email enqueued")
        return _PASSWORD_RESET_GENERIC_RESPONSE

    async def reset_password(
        self, token: str, new_password: str, confirm_password: str
    ) -> object:
        """Reset a password and revoke every session the user holds.

        Returns the ``User`` it re-hashed, with no annotation: this context may
        not name the user context's entity (R2), and an unevaluated annotation
        would still be an import to the boundary checker. The caller is
        ``auth_router``, which only logs the id.
        """
        if new_password != confirm_password:
            raise UnauthorizedError("Passwords do not match")
        validate_password_strength(new_password)

        payload = decode_password_reset_token(token=token)
        if not await self._tokens.consume_password_reset_token(
            token=token, exp=payload["exp"]
        ):
            raise UnauthorizedError("Reset token has already been used")
        async with self.uow:
            user = await self.uow.user_repo.get_user_by_id(payload["user_id"])
            if not user:
                raise UnauthorizedError("Invalid token")
            user.set_password_hash(await asyncio.to_thread(hash_password, new_password))
            await self.uow.user_repo.save(user)
            await self.uow.session_repo.revoke_user_sessions(
                user_id=user.id,
                revoked_at=datetime.now(UTC),
            )
        return user

    # Rotate sessions and apply rate limiting
    async def rotate_session(
        self, refresh_token: str, user_agent: str | None, ip_address: str | None
    ):
        """Rotate session and apply rate limiting."""
        await self._abuse.guard_session_refresh(ip=ip_address)

        user, access_token, new_refresh = await self._rotate_session(
            refresh_token, user_agent, ip_address
        )
        return user, access_token, new_refresh

    # Rotate sessions
    async def _rotate_session(
        self, refresh_token: str, user_agent: str | None, ip_address: str | None
    ):
        refresh_hash = self._hash_refresh_token(refresh_token)
        now = datetime.now(UTC)
        async with self.uow:
            session = await self.uow.session_repo.get_by_refresh_hash(refresh_hash)
            expires_at = self._as_utc(session.expires_at) if session else None
            if not session or session.revoked_at or not expires_at or expires_at <= now:
                raise UnauthorizedError("Invalid or expired session")

            user = await self.uow.user_repo.get_user_by_id(session.user_id)
            if not user:
                raise NotFoundError("User not found")
            if user.status != UserStatus.VERIFIED:
                raise UnauthorizedError("Email not approved")

            new_refresh = secrets.token_urlsafe(32)
            session.rotate(
                new_refresh_token_hash=self._hash_refresh_token(new_refresh),
                rotated_at=now,
                user_agent=user_agent,
                ip_address=ip_address,
            )
            # This line did not exist. Rotation used to depend on session
            # autoflush, so a lost write left the old refresh token working
            # while the client was handed a new one it could never use.
            await self.uow.session_repo.save(session)
            session_id = session.id

        # The rotated access token stays bound to the same session, so revoking
        # that session invalidates both the refresh token and the access token.
        access_token = self._access_token_for(user, session_id)
        return user, access_token, new_refresh

    # Revoke a session
    async def revoke_session(self, refresh_token: str) -> None:
        """Revoke user sessions."""
        refresh_hash = self._hash_refresh_token(refresh_token)
        now = datetime.now(UTC)
        async with self.uow:
            session = await self.uow.session_repo.get_by_refresh_hash(refresh_hash)
            if not session:
                return
            session.revoke(now)
            # Also autoflush-dependent before, with the same consequence:
            # logout returned 200 and the session stayed usable.
            await self.uow.session_repo.save(session)

    # Hash the refresh token
    def _hash_refresh_token(self, refresh_token: str) -> str:
        """Hashes refresh token."""
        return hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()

    @staticmethod
    def _as_utc(value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            # Some DB backends (e.g., SQLite) return naive datetimes.
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    def _is_email_valid_for_delivery(self, email: str) -> bool:
        # SMTP/email legitimacy validation hook can be plugged in here later.
        return bool(email and "@" in email)
