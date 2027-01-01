import json
import logging
from pathlib import Path

from app.core.config import settings
from app.infrastructure.database.unit_of_work import UnitOfWork
from app.infrastructure.email.queue_service import EmailQueueService
from app.modules.authentication.application.auth_service import AuthService
from app.modules.security.abuse_protection import AbuseProtection
from app.modules.security.dependencies import get_abuse_protection
from app.modules.shared.dependencies import get_db, get_email_queue
from app.modules.user.schema.user_schema import ProfileResponse
from fastapi import (
    APIRouter,
    Depends,
    Form,
    HTTPException,
    Request,
    Response,
    status,
)
from fastapi.responses import HTMLResponse
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.ext.asyncio import AsyncSession

from ...authentication.schemas.password_reset_request_schema import (
    PasswordResetRequestSchema,
)

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])

# === Configure logging ===
logger = logging.getLogger(__name__)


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


def _set_auth_cookies(
    response: Response, access_token: str, refresh_token: str
) -> None:
    access_max_age = settings.LOGIN_TOKEN_EXPIRE_MINUTES * 60
    refresh_max_age = settings.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60

    response.set_cookie(
        key=settings.ACCESS_COOKIE_NAME,
        value=access_token,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        max_age=access_max_age,
        path=settings.ACCESS_COOKIE_PATH,
        domain=settings.COOKIE_DOMAIN,
    )
    response.set_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        value=refresh_token,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        max_age=refresh_max_age,
        path=settings.REFRESH_COOKIE_PATH,
        domain=settings.COOKIE_DOMAIN,
    )


def _clear_auth_cookies(response: Response) -> None:
    response.delete_cookie(
        key=settings.ACCESS_COOKIE_NAME,
        path=settings.ACCESS_COOKIE_PATH,
        domain=settings.COOKIE_DOMAIN,
    )
    response.delete_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        path=settings.REFRESH_COOKIE_PATH,
        domain=settings.COOKIE_DOMAIN,
    )


# Login route
@router.post("/login", response_model=ProfileResponse, status_code=200)
async def login(
    request: Request,
    response: Response,
    form_data: OAuth2PasswordRequestForm = Depends(),
    service: AuthService = Depends(get_auth_service),
    abuse: AbuseProtection = Depends(get_abuse_protection),
):
    username = (form_data.username or "").strip()
    password = form_data.password

    user_agent = request.headers.get("user-agent") if request else None
    # Must go through get_client_ip() so the brute-force limiter is keyed the
    # same way as every other guarded endpoint. Reading request.client.host
    # directly keys the limiter on the proxy's address, so behind a load
    # balancer every user shares one bucket and a single attacker can lock out
    # login for everyone.
    ip_address = abuse.get_client_ip(request)

    user, access_token, refresh_token = await service.login(
        username,
        password,
        ip_address,
        user_agent,
    )

    request.state.audit_actor_user_id = user.id
    # Set cookies
    _set_auth_cookies(response, access_token, refresh_token)
    logger.info(
        "[auth.login] user_id=%s origin=%s set_cookies=%s secure=%s samesite=%s domain=%s refresh_path=%s",
        user.id,
        request.headers.get("origin"),
        [settings.ACCESS_COOKIE_NAME, settings.REFRESH_COOKIE_NAME],
        settings.COOKIE_SECURE,
        settings.COOKIE_SAMESITE,
        settings.COOKIE_DOMAIN,
        settings.REFRESH_COOKIE_PATH,
    )
    payload = {
        "user_id": user.id,
        "token_type": "bearer",
        "role": user.role.value if hasattr(user.role, "value") else str(user.role),
    }
    if settings.EXPOSE_ACCESS_TOKEN_IN_BODY:
        payload["access_token"] = access_token
    return payload


# Logout route
@router.post("/refresh", response_model=ProfileResponse, status_code=200)
async def refresh_session(
    request: Request,
    response: Response,
    service: AuthService = Depends(get_auth_service),
    abuse: AbuseProtection = Depends(get_abuse_protection),
):

    # Get refresh token from cookie
    has_access_cookie = (
        bool(request.cookies.get(settings.ACCESS_COOKIE_NAME)) if request else False
    )
    # print(has_access_cookie)
    refresh_token = (
        request.cookies.get(settings.REFRESH_COOKIE_NAME) if request else None
    )
    # print("REFRESH TOKEN:", refresh_token)
    logger.info(
        "[auth.refresh] origin=%s has_access_cookie=%s has_refresh_cookie=%s",
        request.headers.get("origin"),
        has_access_cookie,
        bool(refresh_token),
    )
    if not refresh_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing refresh token"
        )

    user_agent = request.headers.get("user-agent") if request else None
    # Same reason as login: keep refresh throttling keyed consistently.
    ip_address = abuse.get_client_ip(request)
    user, access_token, new_refresh = await service.rotate_session(
        refresh_token=refresh_token,
        user_agent=user_agent,
        ip_address=ip_address,
    )
    _set_auth_cookies(response, access_token, new_refresh)
    logger.info(
        "[auth.refresh] user_id=%s rotated_refresh_cookie=true",
        user.id,
    )
    payload = {
        "user_id": user.id,
        "token_type": "bearer",
        "role": user.role.value if hasattr(user.role, "value") else str(user.role),
    }
    if settings.EXPOSE_ACCESS_TOKEN_IN_BODY:
        payload["access_token"] = access_token
    return payload


# Logout route
@router.post("/logout", status_code=204)
async def logout(
    request: Request,
    response: Response,
    service: AuthService = Depends(get_auth_service),
):
    refresh_token = (
        request.cookies.get(settings.REFRESH_COOKIE_NAME) if request else None
    )
    if refresh_token:
        await service.revoke_session(refresh_token=refresh_token)
    _clear_auth_cookies(response)


# Verify route
@router.get("/verify", status_code=200)
async def verify_email(
    token: str,
    service: AuthService = Depends(get_auth_service),
):
    await service.verify_user_account(token=token)
    return {"message": "Account verified"}


# Email verification page
@router.get("/verify-page", response_class=HTMLResponse, status_code=200)
def verify_page():
    template_path = (
        Path(__file__).resolve().parents[3]
        / "infrastructure"
        / "email"
        / "templates"
        / "verification_page.html"
    )
    html = template_path.read_text(encoding="utf-8")
    frontend_origins = [
        origin.strip() for origin in settings.FRONTEND_URL.split(",") if origin.strip()
    ]
    login_base_url = (
        frontend_origins[0] if frontend_origins else "http://localhost:3000"
    ).rstrip("/")
    login_url = f"{login_base_url}/?page=login"
    html = html.replace("__LOGIN_URL_JSON__", json.dumps(login_url))
    return HTMLResponse(content=html)


# Password reset routes
@router.post("/password-reset/requests", status_code=200)
async def request_password_reset(
    request: Request,
    email: str = Form(...),
    service: AuthService = Depends(get_auth_service),
    abuse: AbuseProtection = Depends(get_abuse_protection),
):
    ip_address = abuse.get_client_ip(request)
    detail = await service.request_password_reset(
        email=email, ip_address=ip_address
    )
    return {"detail": detail}


# Password reset confirmation route
@router.post("/password-reset/confirm", status_code=200)
async def confirm_password_reset(
    request: Request,
    payload: PasswordResetRequestSchema,
    service: AuthService = Depends(get_auth_service),
    abuse: AbuseProtection = Depends(get_abuse_protection),
):
    ip_address = abuse.get_client_ip(request)
    await abuse.guard_password_reset_confirm(ip=ip_address)

    user = await service.reset_password(
        token=payload.token,
        new_password=payload.new_password,
        confirm_password=payload.confirm_password,
    )

    return {"detail": "Password reset successful"}


# Password reset page
@router.get(
    "/password-reset/page",
    response_class=HTMLResponse,
    status_code=200,
)
def password_reset_page(token: str):
    template_path = (
        Path(__file__).resolve().parents[3]
        / "infrastructure"
        / "email"
        / "templates"
        / "password_reset_page.html"
    )

    html = template_path.read_text(encoding="utf-8")

    frontend_origins = [
        origin.strip() for origin in settings.FRONTEND_URL.split(",") if origin.strip()
    ]

    login_base_url = (
        frontend_origins[0] if frontend_origins else "http://localhost:3000"
    ).rstrip("/")

    login_url = f"{login_base_url}/?page=login"

    # Set this to the actual forgot-password route in your frontend.
    forgot_url = f"{login_base_url}/forgot-password"

    html = (
        html.replace("__TOKEN_JSON__", json.dumps(token))
        .replace("__LOGIN_URL_JSON__", json.dumps(login_url))
        .replace("__FORGOT_URL_JSON__", json.dumps(forgot_url))
    )

    return HTMLResponse(content=html)
