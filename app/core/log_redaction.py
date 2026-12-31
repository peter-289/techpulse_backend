"""Credential redaction shared by log formatters and the operator log tail.

Logs are emitted with credential values removed, not only when an operator
reads them back through the admin endpoint. The patterns cover key=value
credentials (``token=...``, ``password=...``, JSON fields, bearer headers) and
sensitive URL query parameters, including signed-download tokens and S3-style
presigned URL parameters.
"""

from __future__ import annotations

import re
from logging import LogRecord

from uvicorn.logging import AccessFormatter, DefaultFormatter

_REDACTED = "[REDACTED]"

#: A credential value: a quoted string, or a run of characters up to the next
#: delimiter. The quoted alternative exists so that a JSON log line loses its
#: value but stays parseable; the bare alternative is the ``key=value`` shape the
#: project's own formatter produces. Quoting is handled *here* rather than in the
#: key group -- if the key group ate the opening quote, the quoted alternative
#: could never match and the closing quote would have nowhere to come from.
_VALUE = r"""(?:"[^"]*"|'[^']*'|[^\s,;}\]&]+)"""

#: Key names that introduce a credential. A stem, optionally qualified on either
#: side, with one deliberate asymmetry:
#:
#: * ``token`` accepts a prefix with or without a separator, so ``access_token``
#:   and camelCase ``refreshToken`` both match.
#: * ``key`` and ``secret`` require a separator, because a prefix-free ``key``
#:   would match inside ``monkey`` and ``keyhole``.
#:
#: Every branch is anchored with ``\b`` afterwards, so ``tokenizer`` is left
#: alone. Over-redacting a field named ``key`` is acceptable; redacting half the
#: words in a log line is not.
_KEY = (
    r"""(?:[A-Za-z0-9_-]*)?token"""
    r"""|(?:[A-Za-z0-9]*[_-])?key"""
    r"""|(?:[A-Za-z0-9]*[_-])?secret"""
    r"""|(?:[A-Za-z0-9]*[_-])?pass(?:word|wd|phrase)"""
    r"""|apikey"""
)

#: A credential behind an ``Authorization`` header. Separate from the pattern
#: above because the value there is a bare token, not a delimited field -- and
#: ``Basic`` is here for the same reason as ``Bearer``: the header is the most
#: common place a live credential reaches a log line at all.
_AUTH_SCHEME_RE = re.compile(
    r"((?:bearer|basic)\s+)[A-Za-z0-9\-\._~\+\/]+=*", flags=re.IGNORECASE
)
_CREDENTIAL_RE = re.compile(
    rf"""(?P<head>\b(?:{_KEY})(?:[-_](?:key|token|secret))?\b['"]?\s*[:=]\s*)"""
    rf"(?P<value>{_VALUE})",
    flags=re.IGNORECASE,
)

#: Query-string keys whose values are bearer credentials or signed-URL
#: material. Applied only after ``?`` or ``&`` so ordinary prose such as
#: "signature=xyz" is not mistaken for a URL parameter.
_QUERY_SENSITIVE_KEY = (
    r"token"
    r"|(?:access|refresh|id|csrf|reset|verify)[_-]?token"
    r"|(?:api[_-]?)?key"
    r"|(?:client[_-])?secret"
    r"|password|passwd|passphrase"
    r"|signature|sig|expires"
    r"|x-amz-[a-z0-9-]+"
    r"|awsaccesskeyid"
)
_QUERY_CREDENTIAL_RE = re.compile(
    rf"(?P<head>[?&](?:{_QUERY_SENSITIVE_KEY})=)"
    rf"(?P<value>[^&#\s\"'<>]+)",
    flags=re.IGNORECASE,
)


def _redact(match: re.Match[str]) -> str:
    """Swap the value, re-emitting the quotes that were removed with it.

    Both quotes come back when the original had them, which is what keeps a JSON
    log line valid: ``{"password": "[REDACTED]"}`` is still a document, whereas
    dropping the value's opening quote would leave a bare ``[REDACTED]`` in a
    string position and break any parser reading the file after this one.
    """
    value = match.group("value")
    quote = value[0] if value[:1] in ('"', "'") else ""
    return f"{match.group('head')}{quote}{_REDACTED}{quote}"


def redact_log_text(line: str) -> str:
    """Replace credential values in one log line, keeping the rest readable."""
    line = _AUTH_SCHEME_RE.sub(rf"\1{_REDACTED}", line)
    line = _CREDENTIAL_RE.sub(_redact, line)
    return _QUERY_CREDENTIAL_RE.sub(
        lambda match: f"{match.group('head')}{_REDACTED}", line
    )


class RedactingDefaultFormatter(DefaultFormatter):
    """Uvicorn's default formatter with credential redaction on every line."""

    def format(self, record: LogRecord) -> str:
        return redact_log_text(super().format(record))


class RedactingAccessFormatter(AccessFormatter):
    """Uvicorn's access formatter with query credentials removed."""

    def format(self, record: LogRecord) -> str:
        return redact_log_text(super().format(record))
