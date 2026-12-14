import aiosmtplib

from app.infrastructure.email.message_builder import BuiltEmail
from app.modules.shared.container import mail_config


async def send_email(email: BuiltEmail) -> None:
    await aiosmtplib.send(
        email.message,
        hostname=mail_config.MAIL_SERVER,
        port=mail_config.MAIL_PORT,
        start_tls=(mail_config.MAIL_STARTTLS and not mail_config.MAIL_SSL_TLS),
        use_tls=mail_config.MAIL_SSL_TLS,
        username=(mail_config.MAIL_USERNAME if mail_config.USE_CREDENTIALS else None),
        password=(mail_config.MAIL_PASSWORD if mail_config.USE_CREDENTIALS else None),
        validate_certs=mail_config.VALIDATE_CERTS,
        recipients=email.recipients,
    )
