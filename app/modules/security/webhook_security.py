"""Reusable verification primitives for future inbound webhooks.

This module deliberately contains no payment behavior. Callers must enqueue
verified events through a durable, idempotent outbox before acknowledging them.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass
from enum import Enum
from typing import Protocol

from fastapi import HTTPException, Request, status
from redis.asyncio import Redis
from redis.exceptions import RedisError

_KEY_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_TOKEN = re.compile(r"^[A-Za-z0-9._~-]{1,255}$")
_SIGNATURE = re.compile(r"^sha256=([0-9a-f]{64})$")
_REPLAY_SCRIPT = """
local nonce_value = redis.call('GET', KEYS[1])
if nonce_value then
    if nonce_value == ARGV[1] then
        return 0
    end
    return -1
end

local event_value = redis.call('GET', KEYS[2])
if event_value then
    if event_value == ARGV[2] then
        redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[3], 'NX')
        return 0
    end
    return -2
end

redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[3], 'NX')
redis.call('SET', KEYS[2], ARGV[2], 'EX', ARGV[3], 'NX')
return 1
"""


class ReplayDecision(Enum):
    NEW = "new"
    DUPLICATE = "duplicate"
    REPLAY = "replay"


class WebhookVerificationError(Exception):
    """The request did not satisfy the webhook security contract."""


class WebhookReplayError(WebhookVerificationError):
    """A nonce or idempotency key was reused for different content."""


@dataclass(frozen=True, slots=True)
class WebhookKey:
    key_id: str
    secret: bytes

    def __post_init__(self) -> None:
        if not _KEY_ID.fullmatch(self.key_id):
            raise ValueError("Webhook key ID must be 1-64 URL-safe characters.")
        if len(self.secret) < 32:
            raise ValueError("Webhook signing keys must contain at least 32 bytes.")


@dataclass(frozen=True, slots=True)
class WebhookKeyring:
    """One or two active keys, allowing rotation without an acceptance gap."""

    keys: tuple[WebhookKey, ...]

    def __post_init__(self) -> None:
        if not 1 <= len(self.keys) <= 2:
            raise ValueError("Webhook keyring must contain one or two active keys.")
        if len({key.key_id for key in self.keys}) != len(self.keys):
            raise ValueError("Webhook key IDs must be unique.")

    def get(self, key_id: str) -> WebhookKey | None:
        return next((key for key in self.keys if key.key_id == key_id), None)


class WebhookReplayStore(Protocol):
    async def reserve(
        self,
        *,
        nonce: str,
        idempotency_key: str,
        body_sha256: str,
        ttl_seconds: int,
    ) -> ReplayDecision: ...


class WebhookEventQueue(Protocol):
    async def enqueue_once(
        self,
        *,
        idempotency_key: str,
        raw_body: bytes,
        body_sha256: str,
    ) -> None: ...


class RedisWebhookReplayStore:
    """Atomic nonce and idempotency reservation backed by Redis.

    Redis errors intentionally propagate. Callers must not acknowledge an event
    when replay protection is unavailable.
    """

    def __init__(self, client: Redis, *, namespace: str = "webhook-security") -> None:
        if not _TOKEN.fullmatch(namespace):
            raise ValueError("Webhook replay namespace is invalid.")
        self._client = client
        self._namespace = namespace

    async def reserve(
        self,
        *,
        nonce: str,
        idempotency_key: str,
        body_sha256: str,
        ttl_seconds: int,
    ) -> ReplayDecision:
        nonce_hash = hashlib.sha256(nonce.encode("utf-8")).hexdigest()
        idempotency_hash = hashlib.sha256(
            idempotency_key.encode("utf-8")
        ).hexdigest()
        nonce_marker = f"{idempotency_hash}:{body_sha256}"
        result = await self._client.eval(
            _REPLAY_SCRIPT,
            2,
            f"{{{self._namespace}}}:nonce:{nonce_hash}",
            f"{{{self._namespace}}}:event:{idempotency_hash}",
            nonce_marker,
            body_sha256,
            ttl_seconds,
        )
        if result == 1:
            return ReplayDecision.NEW
        if result == 0:
            return ReplayDecision.DUPLICATE
        return ReplayDecision.REPLAY


@dataclass(frozen=True, slots=True)
class VerifiedWebhook:
    raw_body: bytes
    idempotency_key: str
    body_sha256: str
    duplicate: bool

    def parse_json(self) -> object:
        """Parse only after signature and replay checks have succeeded."""
        try:
            return json.loads(self.raw_body)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise WebhookVerificationError("Webhook body is not valid JSON.") from exc


def _signature_input(
    *,
    key_id: str,
    timestamp: str,
    nonce: str,
    idempotency_key: str,
    raw_body: bytes,
) -> bytes:
    return (
        f"{key_id}.{timestamp}.{nonce}.{idempotency_key}.".encode("ascii")
        + raw_body
    )


def signature_for(
    *,
    key: WebhookKey,
    timestamp: str,
    nonce: str,
    idempotency_key: str,
    raw_body: bytes,
) -> str:
    """Create the canonical signature expected by :class:`WebhookVerifier`."""
    digest = hmac.new(
        key.secret,
        _signature_input(
            key_id=key.key_id,
            timestamp=timestamp,
            nonce=nonce,
            idempotency_key=idempotency_key,
            raw_body=raw_body,
        ),
        hashlib.sha256,
    ).hexdigest()
    return f"sha256={digest}"


class WebhookVerifier:
    def __init__(
        self,
        *,
        keyring: WebhookKeyring,
        replay_store: WebhookReplayStore,
        max_body_bytes: int = 1024 * 1024,
        timestamp_tolerance_seconds: int = 300,
        replay_ttl_seconds: int = 600,
    ) -> None:
        if max_body_bytes < 1:
            raise ValueError("Webhook body limit must be positive.")
        if timestamp_tolerance_seconds < 1:
            raise ValueError("Webhook timestamp tolerance must be positive.")
        if replay_ttl_seconds < timestamp_tolerance_seconds:
            raise ValueError("Replay retention must cover the timestamp window.")
        self._keyring = keyring
        self._replay_store = replay_store
        self._max_body_bytes = max_body_bytes
        self._timestamp_tolerance_seconds = timestamp_tolerance_seconds
        self._replay_ttl_seconds = replay_ttl_seconds

    async def verify(
        self,
        *,
        raw_body: bytes,
        key_id: str,
        timestamp: str,
        nonce: str,
        idempotency_key: str,
        signature: str,
        now: int | None = None,
    ) -> VerifiedWebhook:
        if len(raw_body) > self._max_body_bytes:
            raise WebhookVerificationError("Webhook body exceeds the configured limit.")
        if not _KEY_ID.fullmatch(key_id):
            raise WebhookVerificationError("Invalid webhook key ID.")
        if not _TOKEN.fullmatch(nonce) or not _TOKEN.fullmatch(idempotency_key):
            raise WebhookVerificationError("Invalid webhook nonce or idempotency key.")
        if not timestamp.isascii() or not timestamp.isdecimal() or len(timestamp) > 12:
            raise WebhookVerificationError("Invalid webhook timestamp.")
        issued_at = int(timestamp)
        current_time = int(time.time()) if now is None else now
        if abs(current_time - issued_at) > self._timestamp_tolerance_seconds:
            raise WebhookVerificationError("Webhook timestamp is outside the allowed window.")

        key = self._keyring.get(key_id)
        match = _SIGNATURE.fullmatch(signature)
        if key is None or match is None:
            raise WebhookVerificationError("Invalid webhook signature.")
        expected = hmac.new(
            key.secret,
            _signature_input(
                key_id=key_id,
                timestamp=timestamp,
                nonce=nonce,
                idempotency_key=idempotency_key,
                raw_body=raw_body,
            ),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected, match.group(1)):
            raise WebhookVerificationError("Invalid webhook signature.")

        body_sha256 = hashlib.sha256(raw_body).hexdigest()
        replay = await self._replay_store.reserve(
            nonce=nonce,
            idempotency_key=idempotency_key,
            body_sha256=body_sha256,
            ttl_seconds=self._replay_ttl_seconds,
        )
        if replay is ReplayDecision.REPLAY:
            raise WebhookReplayError("Webhook nonce or idempotency key was replayed.")
        return VerifiedWebhook(
            raw_body=raw_body,
            idempotency_key=idempotency_key,
            body_sha256=body_sha256,
            duplicate=replay is ReplayDecision.DUPLICATE,
        )

    async def verify_request(self, request: Request) -> VerifiedWebhook:
        raw_body = await read_limited_body(request, max_bytes=self._max_body_bytes)
        try:
            return await self.verify(
                raw_body=raw_body,
                key_id=request.headers["x-webhook-key-id"],
                timestamp=request.headers["x-webhook-timestamp"],
                nonce=request.headers["x-webhook-nonce"],
                idempotency_key=request.headers["x-webhook-idempotency-key"],
                signature=request.headers["x-webhook-signature"],
            )
        except KeyError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing webhook authentication header.",
            ) from exc
        except WebhookReplayError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc
        except WebhookVerificationError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(exc),
            ) from exc
        except RedisError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Webhook replay protection is unavailable.",
            ) from exc


async def verify_and_enqueue(
    *,
    request: Request,
    verifier: WebhookVerifier,
    queue: WebhookEventQueue,
) -> VerifiedWebhook:
    """Verify and durably enqueue before the caller sends a quick 2xx response.

    The queue must enforce uniqueness on ``idempotency_key``. It is called for
    verified retries as well, so a retry can recover an enqueue that failed
    after the nonce was reserved.
    """
    verified = await verifier.verify_request(request)
    await queue.enqueue_once(
        idempotency_key=verified.idempotency_key,
        raw_body=verified.raw_body,
        body_sha256=verified.body_sha256,
    )
    return verified


async def read_limited_body(request: Request, *, max_bytes: int) -> bytes:
    """Read a request incrementally and stop as soon as its size limit is hit."""
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > max_bytes:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail="Webhook body exceeds the configured limit.",
                )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid Content-Length header.",
            ) from exc

    body = bytearray()
    stream = request.stream()
    try:
        async for chunk in stream:
            if len(body) + len(chunk) > max_bytes:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail="Webhook body exceeds the configured limit.",
                )
            body.extend(chunk)
    finally:
        await stream.aclose()
    return bytes(body)
