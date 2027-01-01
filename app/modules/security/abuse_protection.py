from __future__ import annotations

import hashlib
import ipaddress
import logging
import threading
import time
from dataclasses import dataclass

from fastapi import Request
from redis.asyncio import Redis

from app.core.config import settings
from app.exceptions.exceptions import TooManyRequestsError

# Get logger
logger = logging.getLogger(__name__)


@dataclass(slots=True)
class Bucket:
    tokens: float
    last_refill: float


@dataclass(frozen=True)
class RateLimitPolicy:
    capacity: int
    refill_rate: float


def _policy_from_settings(limit: int, window_seconds: int) -> RateLimitPolicy:
    safe_limit = max(1, int(limit))
    safe_window = max(1, int(window_seconds))
    return RateLimitPolicy(capacity=safe_limit, refill_rate=safe_limit / safe_window)


LOGIN_POLICY = _policy_from_settings(
    settings.AUTH_LOGIN_RATE_LIMIT, settings.AUTH_LOGIN_WINDOW_SECONDS
)
REGISTRATION_POLICY = RateLimitPolicy(capacity=3, refill_rate=3 / 300)
PASSWORD_RESET_POLICY = _policy_from_settings(
    settings.AUTH_PASSWORD_RESET_REQUEST_RATE_LIMIT,
    settings.AUTH_PASSWORD_RESET_REQUEST_WINDOW_SECONDS,
)
PASSWORD_RESET_CONFIRM_POLICY = _policy_from_settings(
    settings.AUTH_PASSWORD_RESET_CONFIRM_RATE_LIMIT,
    settings.AUTH_PASSWORD_RESET_CONFIRM_WINDOW_SECONDS,
)
OTP_POLICY = RateLimitPolicy(capacity=1, refill_rate=1 / 3600)
SESSION_POLICY = _policy_from_settings(
    settings.AUTH_REFRESH_RATE_LIMIT, settings.AUTH_REFRESH_WINDOW_SECONDS
)
DOWNLOAD_POLICY = RateLimitPolicy(capacity=1, refill_rate=1 / 30)

# Upper bound for the in-process fallback buckets, so a long-running process
# cannot accumulate one entry per distinct IP indefinitely.
_MEMORY_BUCKET_LIMIT = 10_000

# One atomic check-and-decrement on the Redis server. Using Redis TIME instead
# of a process clock keeps replicas in agreement, and running the read and write
# inside one script means concurrent requests cannot all observe the same token
# count before any of them decrements it.
_REDIS_RATE_LIMIT_SCRIPT = """
local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local refill_rate = tonumber(ARGV[2])
local ttl = tonumber(ARGV[3])

local redis_time = redis.call('TIME')
local now = tonumber(redis_time[1]) + tonumber(redis_time[2]) / 1000000

local data = redis.call('HMGET', key, 'tokens', 'last_refill')
local tokens = tonumber(data[1])
local last_refill = tonumber(data[2])
if tokens == nil or last_refill == nil then
    tokens = capacity
    last_refill = now
end

local elapsed = now - last_refill
if elapsed > 0 then
    tokens = math.min(capacity, tokens + elapsed * refill_rate)
end

if tokens < 1 then
    redis.call('EXPIRE', key, ttl)
    return 0
end

tokens = tokens - 1
redis.call('HSET', key, 'tokens', tostring(tokens), 'last_refill', tostring(now))
redis.call('EXPIRE', key, ttl)
return 1
"""


class AbuseProtection:
    def __init__(self, redis_client: Redis | None) -> None:
        self._redis = redis_client
        self._memory_buckets: dict[str, Bucket] = {}
        self._one_time_memory: dict[str, int] = {}
        self._lock = threading.Lock()

    @property
    def redis_client(self) -> Redis | None:
        return self._redis

    def _evict_expired(self, now: float) -> None:
        """Drop stale in-memory buckets so the dicts cannot grow unbounded.

        Caller must hold ``self._lock``.
        """
        stale = [
            key
            for key, expires_at in self._one_time_memory.items()
            if expires_at <= now
        ]
        for key in stale:
            del self._one_time_memory[key]

    @staticmethod
    def _hash(value: str) -> str:
        return hashlib.sha256(value.encode("utf-8")).hexdigest()

    def _login_key(self, ip: str, username: str) -> str:
        return f"abuse:login:{self._hash(ip)}:{self._hash(username.lower())}"

    def _registration_key(self, ip: str) -> str:
        return f"abuse:registration:{self._hash(ip)}"

    def _password_reset_key(self, email: str) -> str:
        # Normalise before hashing so casing or surrounding whitespace cannot
        # mint a fresh bucket for the same inbox.
        normalized = (email or "").strip().lower()
        return f"abuse:password_reset:email:{self._hash(normalized)}"

    def _password_reset_ip_key(self, ip: str) -> str:
        return f"abuse:password_reset:ip:{self._hash(ip)}"

    def _password_reset_confirm_key(self, ip: str) -> str:
        return f"abuse:password_reset_confirm:{self._hash(ip)}"

    # TODO: Implement OTP
    def _otp_key(self, email: str) -> str:
        return f"abuse:otp:{self._hash(email)}"

    def _session_key(self, ip: str) -> str:
        return f"abuse:session_refresh:{self._hash(ip)}"

    # Download key generation
    def _download_key(self, ip: str) -> str:
        return f"abuse:download:{self._hash(ip)}"

    async def _allow(self, key: str, policy: RateLimitPolicy) -> bool:
        if self._redis is not None:
            try:
                return await self._allow_redis(key=key, policy=policy)
            except Exception as exc:
                if settings.is_production:
                    # A per-process fallback multiplies the effective limit by
                    # the replica count and forgets state on restart. In
                    # production an unavailable limiter must deny, not guess.
                    logger.error(
                        "Redis rate limiting failed in production, denying request: %s",
                        exc,
                    )
                    return False
                # Development/test Redis being unreachable is an expected
                # condition: keep a local limiter rather than failing open.
                logger.warning("Redis rate limiting failed: %s", exc)
        elif settings.is_production:
            logger.error(
                "Redis is not configured in production; denying rate-limited request"
            )
            return False

        # A failure here is a bug in the limiter itself, not an outage, so it
        # must not be swallowed into a silent deny-all.
        return await self._allow_memory(key=key, policy=policy)

    async def _allow_memory(self, key: str, policy: RateLimitPolicy) -> bool:
        now = time.monotonic()
        with self._lock:
            if len(self._memory_buckets) > _MEMORY_BUCKET_LIMIT:
                # Buckets that have fully refilled carry no state worth keeping.
                self._memory_buckets = {
                    bucket_key: bucket
                    for bucket_key, bucket in self._memory_buckets.items()
                    if bucket.tokens < policy.capacity
                }

            bucket = self._memory_buckets.get(key)
            if bucket is None:
                bucket = Bucket(tokens=float(policy.capacity), last_refill=now)
                self._memory_buckets[key] = bucket

            elapsed = now - bucket.last_refill
            bucket.tokens = min(
                float(policy.capacity),
                bucket.tokens + elapsed * policy.refill_rate,
            )
            bucket.last_refill = now

            if bucket.tokens < 1:
                return False

            bucket.tokens -= 1
            return True

    async def _allow_redis(self, key: str, policy: RateLimitPolicy) -> bool:
        """Atomic Redis rate limiting implementation."""
        ttl = max(1, int(policy.capacity / policy.refill_rate))
        result = await self._redis.eval(
            _REDIS_RATE_LIMIT_SCRIPT,
            1,
            key,
            policy.capacity,
            policy.refill_rate,
            ttl,
        )
        return bool(result)

    async def guard_login(self, ip: str, username: str) -> None:
        """Login rate limiter"""
        if not await self._allow(self._login_key(ip, username), LOGIN_POLICY):
            raise TooManyRequestsError(
                "Too many login attempts! Please try again later."
            )

    async def guard_registration(self, ip: str) -> None:
        """Registration rate limiter"""
        if not await self._allow(self._registration_key(ip), REGISTRATION_POLICY):
            raise TooManyRequestsError(
                "Too many registration attempts! Please try again later."
            )

    async def guard_password_reset(self, ip: str, email: str) -> None:
        """Password reset request limiter.

        Two independent buckets are required: per-IP stops one client spraying
        many addresses, while per-email stops many clients targeting one inbox.
        A combined key would allow either dimension to be rotated for free.
        """
        if not await self._allow(
            self._password_reset_ip_key(ip), PASSWORD_RESET_POLICY
        ):
            raise TooManyRequestsError(
                "Too many password reset requests! Try again later."
            )
        if not await self._allow(
            self._password_reset_key(email), PASSWORD_RESET_POLICY
        ):
            raise TooManyRequestsError(
                "Too many password reset requests! Try again later."
            )

    async def guard_password_reset_confirm(self, ip: str) -> None:
        """Password reset confirmation limiter, keyed by client IP."""
        if not await self._allow(
            self._password_reset_confirm_key(ip), PASSWORD_RESET_CONFIRM_POLICY
        ):
            raise TooManyRequestsError(
                "Too many password reset attempts! Try again later."
            )

    async def guard_session_refresh(self, ip: str) -> None:
        """Session refresh rate limiter"""
        if not await self._allow(self._session_key(ip), SESSION_POLICY):
            raise TooManyRequestsError(
                "Too many session refresh requests! Please try again later."
            )

    async def guard_otp_resend(self, email: str) -> None:
        """OTP resend rate limiter"""
        if not await self._allow(self._otp_key(email), OTP_POLICY):
            raise TooManyRequestsError(
                "Too many OTP resend requests! Please try again later."
            )

    async def guard_download(self, ip: str) -> None:
        """Downloads rate limiter"""
        if not await self._allow(self._download_key(ip), DOWNLOAD_POLICY):
            raise TooManyRequestsError(
                "Too many download requests! Please try again later"
            )

    def _once_key(self, scope: str, identifier: str) -> str:
        return f"abuse.once:{scope}:{self._hash(identifier.lower())}"

    async def acquire_once(self, scope: str, identifier: str, ttl_seconds: int) -> bool:
        """Acquires a lock and prevents the same event from executing twice."""
        key = self._once_key(scope=scope, identifier=identifier)

        if self._redis is not None:
            try:
                acquired = await self._redis.set(key, "1", ex=ttl_seconds, nx=True)
                return bool(acquired)
            except Exception as exc:
                # This is replay protection, not throttling. Falling back to the
                # in-process dict here would make the guarantee per-worker, so a
                # replayed token would be accepted by any other worker or replica.
                # Fail closed instead: the user retries, which is recoverable.
                logger.error(
                    "Redis acquire_once() failed, denying to preserve single-use guarantee: %s",
                    exc,
                )
                return False

        # No Redis configured at all (single-process dev/test). The in-process
        # lock is the best available guarantee.
        now = int(time.time())
        expires_at = now + ttl_seconds
        with self._lock:
            self._evict_expired(float(now))
            existing = self._one_time_memory.get(key)
            if existing is not None and existing > now:
                return False
            self._one_time_memory[key] = expires_at
            return True

    def get_client_ip(self, request: Request) -> str:
        """
        Extract the client IP from a request.

        Only reads ``X-Forwarded-For`` / ``X-Real-IP`` when
        ``settings.TRUST_PROXY_HEADERS`` is enabled, because both headers are
        trivially spoofable by the client. Trusting them unconditionally lets an
        attacker mint a fresh rate-limit bucket per request, which fully defeats
        the login brute-force limiter.

        With the default (untrusted) setting the socket peer is used, which is
        the only address the client cannot choose itself.
        """
        peer = request.client.host if request.client else ""
        if settings.TRUST_PROXY_HEADERS and self._is_trusted_proxy(peer):
            x_forwarded_for: str | None = request.headers.get("x-forwarded-for")
            if x_forwarded_for:
                ip = x_forwarded_for.split(",")[0].strip()
                if ip:
                    return ip

            x_real_ip: str | None = request.headers.get("x-real-ip")
            if x_real_ip:
                return x_real_ip.strip()

        return peer

    @staticmethod
    def _is_trusted_proxy(peer: str) -> bool:
        """Whether the connecting peer is one of the configured proxies.

        ``FORWARDED_ALLOW_IPS`` has the same shape uvicorn accepts: a
        comma-separated list of addresses/CIDRs. ``*`` is deliberately never
        honoured, matching docker-entrypoint.sh's refusal to start with it.
        """
        if not peer:
            return False
        allowed = (settings.FORWARDED_ALLOW_IPS or "").strip()
        if not allowed:
            return False
        try:
            peer_ip = ipaddress.ip_address(peer)
        except ValueError:
            return False
        if isinstance(peer_ip, ipaddress.IPv6Address) and peer_ip.ipv4_mapped:
            peer_ip = peer_ip.ipv4_mapped
        for entry in allowed.split(","):
            network = entry.strip()
            if not network or network == "*":
                continue
            try:
                parsed = ipaddress.ip_network(network, strict=False)
            except ValueError:
                continue
            if peer_ip in parsed:
                return True
        return False
