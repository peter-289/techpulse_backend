"""HMAC-SHA256 signed download URLs.

The signer owns the *shape* of a signed URL, because only it knows which route
the token will be presented to. It does not own whether that URL may be issued:
authorization happens before :meth:`HmacDownloadUrlSigner.create_url` is called,
and the serving endpoint re-verifies the token without re-authorizing.

It lives beside the storage adapters rather than inside one: the signed URL
addresses the API's serving route, not the storage backend, so the signer is
independent of where the bytes live.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import PurePosixPath
from urllib.parse import quote

from app.modules.software_management.domain.ports.download_signer import (
    SIGNED_DOWNLOAD_METHODS,
    SIGNED_DOWNLOAD_ROUTE,
    DownloadSigner,
    SignedDownloadUrl,
    TokenRejectionReason,
    TokenVerification,
)

__all__ = [
    "DownloadUrlSignerSettings",
    "HmacDownloadUrlSigner",
    "SignedDownloadUrl",
    "TokenRejectionReason",
    "TokenVerification",
]

#: A hex-encoded SHA-256 HMAC digest. Checked before any comparison so a token
#: of the wrong shape is reported as malformed rather than as a signature
#: mismatch, and so ``hmac.compare_digest`` is never handed non-hex input.
_HEX_DIGITS = re.compile(r"\A[0-9a-f]{64}\Z")

#: A Windows drive prefix -- ``C:`` or ``C:/Windows/...``. Matched after
#: separators have been normalised, so the backslash spellings are covered too.
#: A UNC path (``\\\\server\\share``) is not matched here; it normalises to one
#: beginning ``//`` and is refused as an absolute path instead.
_DRIVE_QUALIFIED = re.compile(r"\A[A-Za-z]:")


@dataclass(frozen=True, slots=True)
class DownloadUrlSignerSettings:
    """Configuration for the HMAC download-URL signer."""

    backend_url: str
    signing_secret: str
    default_expiry_seconds: int = 900
    download_path: str = SIGNED_DOWNLOAD_ROUTE


def _join_url_path(*segments: str) -> str:
    """Join URL path segments with exactly one separator between each.

    Every segment is stripped of surrounding whitespace and leading/trailing
    separators before joining, so no combination of ``"/"``, ``""`` or
    ``"downloads/"`` can produce ``//`` after the scheme or a duplicated
    separator at a boundary. Segments that reduce to nothing are dropped, which
    is what makes ``download_path="/"`` and ``download_path=""`` mean "no prefix"
    instead of "a slash of their own".

    Absolute inputs are treated as path segments rather than as a replacement for
    the whole path: a leading ``/`` is stripped, so a misconfigured segment
    cannot silently truncate everything before it.
    """
    cleaned = [segment.strip().strip("/") for segment in segments]
    joined = "/".join(part for part in cleaned if part)
    return f"/{joined}" if joined else ""


def _quote_storage_key_path(storage_key: str) -> str:
    """Percent-encode a storage key for use as a ``{storage_key:path}`` tail.

    ``/`` stays safe because the route reads the key as a hierarchy; every other
    reserved character in a segment is escaped. Encoding the whole key at once
    with ``safe=""`` would collapse the hierarchy into a single segment and the
    route would no longer recognise it.
    """
    return "/".join(quote(segment, safe="") for segment in storage_key.split("/"))


def _rejected(reason: TokenRejectionReason) -> TokenVerification:
    """Build the rejection result for ``reason``."""
    return TokenVerification(valid=False, reason=reason)


def _validate_storage_key(storage_key: str) -> str:
    """Normalize and validate a logical storage key.

    A storage key is a logical identifier relative to the store's root. It is
    **not** an absolute filesystem path.

    Examples
    --------
    Valid:
      software/123/v1/setup.exe
      artifacts/abc/file.zip

    Invalid:
      ../secret.txt
      /etc/passwd
      C:\\Windows\\System32
      ""
      "   "

    Returns:
        Canonical POSIX path string.

    Raises:
        ValueError:
            If the storage key is malformed or unsafe.
    """
    if storage_key is None:
        raise ValueError("Storage key cannot be None.")

    key = storage_key.strip()

    if not key:
        raise ValueError("Storage key cannot be empty.")

    # Normalize Windows separators.
    key = key.replace("\\", "/")

    path = PurePosixPath(key)

    # Reject absolute paths.
    if path.is_absolute():
        raise ValueError("Absolute storage paths are not permitted.")

    # Reject path traversal.
    if ".." in path.parts:
        raise ValueError("Path traversal is not permitted.")

    # Reject Windows drive prefixes (e.g. C:).
    # ``PurePosixPath.drive`` is checked too, and is always empty: it is a
    # Windows-only attribute and reading it off a POSIX path is how the previous
    # version of this check came to be dead code. A key only counts as relative if
    # it survives this as well.
    if path.drive or _DRIVE_QUALIFIED.match(key):
        raise ValueError("Drive-qualified paths are not permitted.")

    # Reject control characters.
    if any(ord(ch) < 32 for ch in key):
        raise ValueError("Storage key contains invalid control characters.")

    # Remove duplicate separators and '.' segments.
    normalized = str(path)

    # Remove any accidental leading slash.
    normalized = normalized.lstrip("/")

    if not normalized:
        raise ValueError("Storage key resolved to an empty path.")

    return normalized


class HmacDownloadUrlSigner(DownloadSigner):
    """Signs and verifies download URLs with HMAC-SHA256.

    The signature is bound to the storage key, the HTTP method and an expiry
    timestamp, which is what stops a valid token being replayed against a
    different artifact, a different verb, or after it expires.

    The URL itself conveys no authorization; callers are responsible for
    ensuring the requester is permitted to download the referenced object
    before invoking :meth:`create_url`.
    """

    def __init__(self, settings: DownloadUrlSignerSettings) -> None:
        self._settings = settings

    def create_url(self, *, storage_key: str, method: str = "GET") -> SignedDownloadUrl:
        """Generate a temporary signed download URL.

        The generated URL is cryptographically signed and bound to:
         - the storage key
         - the HTTP method
         - an expiration timestamp

        The key is part of the signed payload, so it cannot be swapped in the
        URL without invalidating the signature. The lifetime comes from
        :attr:`DownloadUrlSignerSettings.default_expiry_seconds`, not from the
        caller.

        Raises:
            ValueError:
                If the storage key is malformed, the base URL is empty, or
                ``method`` is not a method signed URLs may be bound to.
        """
        expiry_seconds = self._settings.default_expiry_seconds
        if expiry_seconds <= 0:
            raise ValueError("Expiration must be greater than zero seconds.")

        key = self._validate_storage_key(storage_key=storage_key)
        method = self._normalize(method)
        if method not in SIGNED_DOWNLOAD_METHODS:
            raise ValueError(
                f"Signed download URLs cannot be bound to method {method!r}."
            )

        expires_at = int(
            self._calculate_expiry(expires_in_seconds=expiry_seconds).timestamp()
        )

        payload = self._build_payload(
            method=method,
            storage_key=key,
            expires_at=expires_at,
        )

        token = self._sign_payload(payload=payload)

        # Generate download URL
        url = self._build_url(
            storage_key=key,
            expires_at=expires_at,
            token=token,
        )
        return SignedDownloadUrl(
            url=url,
            expires_at=expires_at,
            token=token,
        )

    def verify_token(
        self,
        *,
        storage_key: str,
        expires: int,
        token: str,
        method: str = "GET",
    ) -> TokenVerification:
        """Verify a signed download token.

        This performs cryptographic verification only. It does not check
        whether the referenced file exists or whether the caller is
        authorized to access it.
        """

        # 1. Validate token presence.
        if not token or not token.strip():
            return _rejected(TokenRejectionReason.MISSING)

        # 2. Validate token format.
        if not _HEX_DIGITS.fullmatch(token):
            return _rejected(TokenRejectionReason.MALFORMED)

        # 3. Normalize and validate HTTP method.
        method = self._normalize(method)

        if method not in SIGNED_DOWNLOAD_METHODS:
            return _rejected(TokenRejectionReason.UNSUPPORTED_METHOD)

        # 4. Validate the storage key.
        try:
            key = self._validate_storage_key(storage_key=storage_key)
        except ValueError:
            return _rejected(TokenRejectionReason.INVALID_RESOURCE)

        # 5. Convert/validate expiry.
        try:
            datetime.fromtimestamp(expires, tz=UTC)
        except (TypeError, ValueError, OverflowError):
            return _rejected(TokenRejectionReason.MALFORMED)

        # 6. Reconstruct exactly the payload that was signed.
        payload = self._build_payload(
            method=method,
            storage_key=key,
            expires_at=expires,
        )

        # 7. Calculate expected signature.
        expected = self._sign_payload(payload=payload)

        # 8. Verify signature before checking expiry.
        if not self._constant_time_compare(expected, token):
            return _rejected(TokenRejectionReason.SIGNATURE_MISMATCH)

        # 9. Signature is authentic, now check whether it has expired.
        expires_at = datetime.fromtimestamp(expires, tz=UTC)
        if expires_at <= datetime.now(UTC):
            return _rejected(TokenRejectionReason.EXPIRED)

        # 10. Everything passed.
        return TokenVerification(valid=True)

    # === HELPERS ===
    def _validate_storage_key(self, storage_key: str) -> str:
        """Validate and normalize a logical storage key.

        Returns:
            Canonical POSIX storage key.

        Raises:
            ValueError:
                If the storage key is malformed or unsafe.
        """
        return _validate_storage_key(storage_key)

    def _calculate_expiry(self, expires_in_seconds: int) -> datetime:
        """Calculate the expiration timestamp for a signed URL."""

        expiry = datetime.now(UTC) + timedelta(seconds=expires_in_seconds)
        return datetime.fromtimestamp(int(expiry.timestamp()), tz=UTC)

    def _build_payload(
        self, *, method: str, storage_key: str, expires_at: int
    ) -> bytes:
        """Build the canonical payload used for signing.

        ``expires_at`` is a Unix timestamp on both the signing and the verifying
        side, so the two always agree on the exact string that is authenticated.
        """

        payload = "\n".join(
            (
                self._normalize(method=method),
                storage_key,
                str(int(expires_at)),
            )
        )
        return payload.encode("utf-8")

    def _sign_payload(self, payload: bytes) -> str:
        """Generate an HMAC SHA-256 signed payload."""
        return hmac.new(
            self._settings.signing_secret.encode("utf-8"), payload, hashlib.sha256
        ).hexdigest()

    def _build_url(self, *, storage_key: str, expires_at: int, token: str) -> str:
        """Construct the full signed URL for the artifact-serving route.

        The storage key is a *logical identifier*, not a filesystem path, and it
        is not the HTTP route either -- it is carried as the ``{storage_key:path}``
        tail of :data:`SIGNED_DOWNLOAD_ROUTE`. Because that tail is a hierarchical
        path converter, the key's own ``/`` separators must survive into the URL:
        encoding them with ``quote(storage_key, safe="")`` produced
        ``software%2F123%2Ffile.pdf``, which is one opaque segment that the route
        would either miss or decode into a key that no longer matched the one that
        was signed. Each segment is therefore encoded individually with ``/`` left
        safe, so a filename containing a space or a ``#`` is escaped while the
        hierarchy stays intact.
        """
        base = self._settings.backend_url.strip().rstrip("/")
        if not base:
            raise ValueError("backend_url must be a non-empty absolute base URL.")

        path = _join_url_path(
            self._settings.download_path, _quote_storage_key_path(storage_key)
        )
        return f"{base}{path}?expires={int(expires_at)}&token={token}"

    def _constant_time_compare(self, expected: str, provided: str) -> bool:
        """Constant-time comparison to prevent timing attacks."""
        return hmac.compare_digest(expected, provided)

    def _normalize(self, method: str) -> str:
        """Normalize an HTTP method"""
        return method.strip().upper()
