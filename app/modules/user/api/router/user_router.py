import logging

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.exceptions.exceptions import DomainError
from app.infrastructure.database.unit_of_work import UnitOfWork
from app.infrastructure.email.queue_service import EmailQueueService
from app.modules.authentication.application.auth_service import AuthService
from app.modules.security.abuse_protection import AbuseProtection
from app.modules.security.dependencies import (
    CurrentUser,
    get_abuse_protection,
    get_current_user,
)
from app.modules.shared.dependencies import get_db, get_email_queue

from ...application.services.user_service import UserService
from ...schema.user_schema import UserCreate, UserRead, UserResponse

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["Users"])


# Get User Service
def get_user_service(
    db: AsyncSession = Depends(get_db),
    abuse_protection: AbuseProtection = Depends(get_abuse_protection),
) -> UserService:
    uow = UnitOfWork(session=db)
    return UserService(uow=uow, abuse_protection=abuse_protection)


def get_auth_service(
    db: AsyncSession = Depends(get_db),
    abuse_protection: AbuseProtection = Depends(get_abuse_protection),
    queue: EmailQueueService = Depends(get_email_queue),
) -> AuthService:
    uow = UnitOfWork(session=db)
    return AuthService(
        uow=uow,
        abuse_protection=abuse_protection,
        email_queue=queue,
        refresh_token_expire_days=settings.REFRESH_TOKEN_EXPIRE_DAYS,
    )


# Registration route
@router.post("/users", response_model=UserResponse, status_code=201)
async def register_user(
    request: Request,
    payload: UserCreate,
    service: UserService = Depends(get_user_service),
    auth_service: AuthService = Depends(get_auth_service),
    abuse_protection: AbuseProtection = Depends(get_abuse_protection),
):
    # The client IP is read here, at the transport edge. The service used to take
    # the whole ``Request`` and call ``get_client_ip`` itself, which is what
    # pulled FastAPI into the application layer.
    user = await service.create_user(
        full_name=payload.full_name,
        username=payload.username,
        email=payload.email,
        password=payload.password,
        gender=payload.gender,
        client_ip=abuse_protection.get_client_ip(request),
    )
    try:
        await auth_service.enqueue_verification_email(payload=user)
        logger.info(
            "Email queued successfully", extra={"user_id": user.id, "email": user.email}
        )
        # logger.warning("Email verification is currently disabled, skipping email queueing", extra={"user_id": user.id})
    except DomainError as exc:
        logger.warning(
            "Failed to queue verification email",
            extra={"user_id": user.id, "error": str(exc)},
        )
    return user


# Get my profile
@router.get("/users/me", response_model=UserRead, status_code=200)
async def get_my_profile(
    service: UserService = Depends(get_user_service),
    current_user: CurrentUser = Depends(get_current_user),
):
    user_id = current_user.user_id
    user = await service.get_user_by_id(user_id=user_id)
    return user
