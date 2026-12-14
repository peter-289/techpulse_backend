import hashlib
import time

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from app.modules.security.webhook_security import (
    ReplayDecision,
    RedisWebhookReplayStore,
    WebhookKey,
    WebhookKeyring,
    WebhookReplayError,
    WebhookVerificationError,
    WebhookVerifier,
    read_limited_body,
    signature_for,
    verify_and_enqueue,
)


class _ReplayStore:
    def __init__(self) -> None:
        self.decision = ReplayDecision.NEW
        self.calls = []

    async def reserve(self, **kwargs) -> ReplayDecision:
        self.calls.append(kwargs)
        return self.decision


def _key(key_id: str = "active-a") -> WebhookKey:
    return WebhookKey(key_id=key_id, secret=(key_id.encode() * 8)[:32].ljust(32, b"x"))


def _request(*, key: WebhookKey, body: bytes, nonce: str, event_id: str) -> Request:
    timestamp = str(int(time.time()))
    signature = signature_for(
        key=key,
        timestamp=timestamp,
        nonce=nonce,
        idempotency_key=event_id,
        raw_body=body,
    )
    headers = [
        (b"x-webhook-key-id", key.key_id.encode()),
        (b"x-webhook-timestamp", timestamp.encode()),
        (b"x-webhook-nonce", nonce.encode()),
        (b"x-webhook-idempotency-key", event_id.encode()),
        (b"x-webhook-signature", signature.encode()),
    ]
    sent = False

    async def receive():
        nonlocal sent
        if sent:
            return {"type": "http.request", "body": b"", "more_body": False}
        sent = True
        return {"type": "http.request", "body": body, "more_body": False}

    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/webhook",
            "headers": headers,
            "query_string": b"",
            "server": ("test", 80),
            "client": ("test", 1234),
            "scheme": "http",
        },
        receive,
    )


async def _verify(
    verifier: WebhookVerifier,
    *,
    key: WebhookKey | None = None,
    timestamp: int | None = None,
    nonce: str = "nonce-1",
    idempotency_key: str = "event-1",
    body: bytes = b'{"ok":true}',
):
    signing_key = key or _key()
    sent_at = str(int(time.time()) if timestamp is None else timestamp)
    return await verifier.verify(
        raw_body=body,
        key_id=signing_key.key_id,
        timestamp=sent_at,
        nonce=nonce,
        idempotency_key=idempotency_key,
        signature=signature_for(
            key=signing_key,
            timestamp=sent_at,
            nonce=nonce,
            idempotency_key=idempotency_key,
            raw_body=body,
        ),
    )


async def test_valid_signature_is_verified_before_json_parsing() -> None:
    store = _ReplayStore()
    verifier = WebhookVerifier(
        keyring=WebhookKeyring((_key(),)),
        replay_store=store,
    )

    verified = await _verify(verifier, body=b'{"ok":true}')

    assert verified.parse_json() == {"ok": True}
    assert verified.body_sha256 == hashlib.sha256(b'{"ok":true}').hexdigest()
    assert verified.idempotency_key == "event-1"
    assert store.calls[0]["nonce"] == "nonce-1"


async def test_invalid_signature_is_rejected_before_nonce_is_reserved() -> None:
    store = _ReplayStore()
    verifier = WebhookVerifier(
        keyring=WebhookKeyring((_key(),)),
        replay_store=store,
    )

    with pytest.raises(WebhookVerificationError, match="signature"):
        await verifier.verify(
            raw_body=b"{}",
            key_id="active-a",
            timestamp=str(int(time.time())),
            nonce="nonce",
            idempotency_key="event",
            signature="sha256=" + "0" * 64,
        )

    assert store.calls == []


async def test_timestamp_outside_five_minute_window_is_rejected() -> None:
    key = _key()
    store = _ReplayStore()
    verifier = WebhookVerifier(
        keyring=WebhookKeyring((key,)),
        replay_store=store,
    )
    old_timestamp = str(int(time.time()) - 301)
    body = b"{}"

    with pytest.raises(WebhookVerificationError, match="timestamp"):
        await verifier.verify(
            raw_body=body,
            key_id=key.key_id,
            timestamp=old_timestamp,
            nonce="nonce",
            idempotency_key="event",
            signature=signature_for(
                key=key,
                timestamp=old_timestamp,
                nonce="nonce",
                idempotency_key="event",
                raw_body=body,
            ),
        )
    assert store.calls == []


async def test_duplicate_event_is_marked_idempotent_and_replay_is_rejected() -> None:
    store = _ReplayStore()
    verifier = WebhookVerifier(
        keyring=WebhookKeyring((_key(),)),
        replay_store=store,
    )

    store.decision = ReplayDecision.DUPLICATE
    verified = await _verify(verifier)
    assert verified.duplicate

    store.decision = ReplayDecision.REPLAY
    with pytest.raises(WebhookReplayError):
        await _verify(verifier)


async def test_invalid_json_is_not_parsed_until_signature_verification_passes() -> None:
    verifier = WebhookVerifier(
        keyring=WebhookKeyring((_key(),)),
        replay_store=_ReplayStore(),
    )
    verified = await _verify(verifier, body=b"not-json")

    with pytest.raises(WebhookVerificationError, match="valid JSON"):
        verified.parse_json()


async def test_key_rotation_accepts_either_of_two_configured_keys() -> None:
    old_key = _key("old")
    new_key = _key("new")
    verifier = WebhookVerifier(
        keyring=WebhookKeyring((old_key, new_key)),
        replay_store=_ReplayStore(),
    )

    assert (await _verify(verifier, key=old_key)).idempotency_key == "event-1"
    assert (await _verify(verifier, key=new_key)).idempotency_key == "event-1"


async def test_verified_duplicate_is_sent_through_idempotent_queue() -> None:
    class _Queue:
        def __init__(self) -> None:
            self.events = []

        async def enqueue_once(self, **kwargs) -> None:
            self.events.append(kwargs)

    key = _key()
    store = _ReplayStore()
    store.decision = ReplayDecision.DUPLICATE
    queue = _Queue()
    verifier = WebhookVerifier(
        keyring=WebhookKeyring((key,)),
        replay_store=store,
    )

    verified = await verify_and_enqueue(
        request=_request(key=key, body=b"{}", nonce="n", event_id="e"),
        verifier=verifier,
        queue=queue,
    )

    assert verified.duplicate
    assert len(queue.events) == 1
    assert queue.events[0]["idempotency_key"] == "e"


def test_keyring_rejects_more_than_two_active_keys() -> None:
    with pytest.raises(ValueError, match="one or two"):
        WebhookKeyring((_key("a"), _key("b"), _key("c")))


@pytest.mark.parametrize(
    ("redis_result", "expected"),
    [
        (1, ReplayDecision.NEW),
        (0, ReplayDecision.DUPLICATE),
        (-1, ReplayDecision.REPLAY),
        (-2, ReplayDecision.REPLAY),
    ],
)
async def test_redis_replay_store_uses_atomic_reservations(redis_result, expected) -> None:
    class _Redis:
        def __init__(self) -> None:
            self.arguments = None

        async def eval(self, *args):
            self.arguments = args
            return redis_result

    client = _Redis()
    store = RedisWebhookReplayStore(client)

    decision = await store.reserve(
        nonce="nonce",
        idempotency_key="event",
        body_sha256="b" * 64,
        ttl_seconds=600,
    )

    assert decision is expected
    assert client.arguments[1] == 2
    assert client.arguments[2].startswith("{webhook-security}:nonce:")
    assert client.arguments[3].startswith("{webhook-security}:event:")


async def test_request_body_limit_is_enforced_while_streaming() -> None:
    chunks = iter((b"1234", b"5678"))

    async def receive():
        try:
            return {"type": "http.request", "body": next(chunks), "more_body": True}
        except StopIteration:
            return {"type": "http.request", "body": b"", "more_body": False}

    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/webhook",
            "headers": [],
            "query_string": b"",
            "server": ("test", 80),
            "client": ("test", 1234),
            "scheme": "http",
        },
        receive,
    )
    with pytest.raises(HTTPException) as exc_info:
        await read_limited_body(request, max_bytes=6)

    assert exc_info.value.status_code == 413
