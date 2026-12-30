from __future__ import annotations

from typing import Protocol, runtime_checkable


@runtime_checkable
class AuthenticationEmailQueue(Protocol):
    """Outbound verification and reset emails, as an opaque enqueue.

    The authentication context decides *that* an email must go out and carries
    the token; how it is delivered (arq queue, SMTP, a console logger in
    development) is the adapter's business. The concrete
    ``EmailQueueService`` satisfies this port structurally; the service never
    imports it, so the use case cannot drift into knowing the transport
    (R4).
    """

    async def enqueue_verification_email(
        self, *, token: str, email: str, name: str
    ) -> None: ...

    async def enqueue_password_reset_email(
        self, *, token: str, email: str, name: str
    ) -> None: ...
