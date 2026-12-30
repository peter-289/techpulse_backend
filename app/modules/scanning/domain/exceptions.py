"""Scanning context's domain exceptions.

These belong to the scanning context and to no other: a scan job's state
machine refusing a transition is a scanning fact, and an R2 boundary means
another context that catches one of these would be holding knowledge of this
context's internals. The relay orchestrator and the worker pools catch
``Exception`` broadly at their boundaries, so nothing outside the context needs
to name these types.
"""

from __future__ import annotations


class ScanJobError(Exception):
    """Base class for scanning domain failures."""


class InvalidStateTransitionError(ScanJobError):
    """Raised when a scan job is asked for a transition its state forbids."""


class InvalidScanJobError(ScanJobError):
    """Raised when a scan job's own metadata is malformed."""


class ReportVerificationError(ScanJobError):
    """Raised when a scanner report fails verification against its job.

    Identity, checksum, size and score are checked here; report signatures are
    the production verifier's concern and are verified separately, before a
    report ever reaches this baseline.
    """
