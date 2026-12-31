"""Filesystem implementation of the log-tail capability.

Reads the tail of one file and redacts it. Lives in this context's
``infrastructure`` because that is where ADR 0001 puts an adapter: it depends on
a capability this context declares, and the module it is wired into imports
nothing from the domain beyond the port.

Why redaction is here and not in the port's caller: the port's contract is that
what comes back is safe to send to a browser, and an implementation that
returned raw lines would satisfy the signature while breaking the promise. The
patterns are private to this module, so there is exactly one definition of
"a credential" in the codebase for this purpose.

The read is synchronous and bounded -- ``deque`` with ``maxlen`` holds at most
``lines`` entries, so memory does not scale with the file -- and it runs on a
worker thread because a multi-hundred-megabyte log on a slow disk would block
the event loop otherwise. The operator endpoint is the only caller and it is
already a ``def``-free async handler, so the hop is worth it.
"""

from __future__ import annotations

import asyncio
from collections import deque
from pathlib import Path

from app.core.log_redaction import redact_log_text


def sanitize(line: str) -> str:
    """Replace credential values in one log line, keeping the rest readable.

    The shared redactor is the single definition of what a credential looks
    like, so the log-tail view and the logs written to disk cannot drift apart.
    """
    return redact_log_text(line)


class FileLogTail:
    """Tail one log file on disk.

    Args:
        path: The file to read. Resolved by the composition root from settings;
            this class does not read the environment, so a test can point it at
            a temporary file.
    """

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)

    @property
    def path(self) -> Path:
        """The file this instance tails, for the endpoint to report back."""
        return self._path

    async def tail(self, *, lines: int) -> list[str]:
        """The last ``lines`` entries of the log, oldest first, redacted."""
        return await asyncio.to_thread(self._read_tail, lines)

    def _read_tail(self, lines: int) -> list[str]:
        """Read and redact synchronously, on a worker thread.

        A missing file yields an empty list rather than an error: the log is
        created by the logging setup, and "the operator asked before anything was
        written" is not a failure.
        """
        if not self._path.exists():
            return []
        with self._path.open("r", encoding="utf-8", errors="replace") as handle:
            recent = deque(handle, maxlen=lines)
        return [sanitize(entry.rstrip("\r\n")) for entry in recent]
