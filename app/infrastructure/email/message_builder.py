from dataclasses import dataclass
from email.message import EmailMessage
from pathlib import Path
from urllib.parse import urlencode

from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.core.config import settings

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"

template_env = Environment(
    loader=FileSystemLoader(TEMPLATES_DIR),
    autoescape=select_autoescape(["html", "xml"]),
)


@dataclass
class BuiltEmail:
    message: EmailMessage
    recipients: list[str]


def _build_email(
    *,
    subject: str,
    recipient: str,
    html_body: str,
    cc: list[str] | None = None,
    bcc: list[str] | None = None,
    reply_to: list[str] | None = None,
) -> BuiltEmail:
    cc = cc or []
    bcc = bcc or []
    reply_to = reply_to or []

    message = EmailMessage()
    message["From"] = settings.EMAIL_FROM
    message["Subject"] = subject
    message["To"] = recipient

    if cc:
        message["Cc"] = ", ".join(cc)

    if reply_to:
        message["Reply-To"] = ", ".join(reply_to)

    message.set_content("Please view this email in an HTML-compatible email client.")
    message.add_alternative(html_body, subtype="html")

    return BuiltEmail(
        message=message,
        recipients=[recipient, *cc, *bcc],
    )


def build_verification_email(
    *,
    token: str,
    email: str,
    name: str,
) -> BuiltEmail:
    query = urlencode({"token": token})
    verification_link = (
        f"{settings.BACKEND_URL.rstrip('/')}/api/v1/auth/verify-page?{query}"
    )

    template = template_env.get_template("verification_email.html")

    html_body = template.render(
        email=email,
        name=name,
        verification_link=verification_link,
    )

    return _build_email(
        subject="Verify your TechPulse account",
        recipient=email,
        html_body=html_body,
    )


def build_password_reset_email(
    *,
    token: str,
    email: str,
    name: str,
) -> BuiltEmail:
    query = urlencode({"token": token})
    reset_link = (
        f"{settings.BACKEND_URL.rstrip('/')}/api/v1/auth/password-reset/page?{query}"
    )

    template = template_env.get_template("password_reset_email.html")

    html_body = template.render(
        email=email,
        name=name,
        password_reset_link=reset_link,
    )

    return _build_email(
        subject="Reset your TechPulse password",
        recipient=email,
        html_body=html_body,
    )
