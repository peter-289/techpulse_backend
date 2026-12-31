"""The server's decision about what a scan *looks like* to its owner.

The security views must not ask the client to interpret raw artifact statuses
and scan-job states: the two enums come from different bounded contexts, carry
different vocabularies (``scan_pending`` vs ``queued``, ``blocked_suspicious``
vs a ``suspicious`` verdict), and a client-side classifier is exactly how a
malicious verdict once rendered as a green check. So the mapping lives here,
on the server, and the wire carries only the decided values.

The rules, in the order they are applied:

1. The **artifact status** decides the outcome. ``scan_failed`` is failed,
   ``blocked_suspicious`` is blocked, ``rejected_malicious`` is rejected,
   ``active`` is passed or published, ``quarantined`` is blocked (a security
   hold on an artifact that once passed; the owner still has to act, so it
   shares the blocked bucket and the contact-support next action).
2. The **job state** only separates *waiting* from *scanning*, for the two
   statuses whose outcome is not decided yet (``scan_pending``, ``scanning``):
   a queued job means waiting, a transferring or scanning job means scanning.
   Any other job state on such an artifact — a completed, failed, cancelled or
   legacy ``submitted``/``running`` job, or a state this code has never seen —
   is a combination this service cannot interpret, and renders as
   ``unavailable`` rather than guessing.
3. ``published`` additionally requires a **published version**: an active
   artifact whose version has not been published is still only "passed".
4. Everything else — an unknown status string, ``deleted``, an empty value —
   is ``unavailable``.

The mappings are keyed on the enum *values* as they are stored (lower-case),
and every input is normalised before lookup, so a row written by either the
aggregate-merge path (upper-case enum names) or the transition path (lower-case
values) renders identically. ``tests/unit/test_security_scan_display.py``
walks every ``ArtifactStatus``, ``ScanJobState`` and ``VersionStatus`` value
and fails if one is left unmapped.
"""

from __future__ import annotations

#: The complete set of states the wire may carry. Anything else is a bug.
DISPLAY_STATES = frozenset(
    {
        "waiting",
        "scanning",
        "passed",
        "published",
        "blocked",
        "rejected",
        "failed",
        "unavailable",
    }
)

#: Artifact statuses whose outcome is not decided by the status alone; the
#: latest scan job's state separates waiting from scanning for these.
_UNDECIDED_ARTIFACT_STATUSES = frozenset({"scan_pending", "scanning"})

#: Job states that mean "the work has not started yet".
_WAITING_JOB_STATES = frozenset({"queued"})

#: Job states that mean "the scanner is working on it". The legacy
#: ``submitted``/``running`` states from the first scanner integration are
#: deliberately *not* here: new jobs never enter them, and a job parked in one
#: is a job nobody is working on, which is what ``unavailable`` reports.
_SCANNING_JOB_STATES = frozenset({"transferring", "scanning"})

#: The version status an active artifact needs for the "published" outcome.
_PUBLISHED_VERSION_STATUS = "published"


def _normalize(value: str | None) -> str:
    return (value or "").strip().lower()


def display_state(
    *,
    artifact_status: str | None,
    scan_job_state: str | None,
    version_status: str | None,
) -> str:
    """Decide one artifact's display state from its raw lifecycle inputs."""
    status = _normalize(artifact_status)

    if status in _UNDECIDED_ARTIFACT_STATUSES:
        job_state = _normalize(scan_job_state)
        if not scan_job_state:
            # No job at all: nothing is in flight yet, so the artifact is
            # waiting for its first scan rather than stuck in an unknown one.
            return "waiting"
        if job_state in _WAITING_JOB_STATES:
            return "waiting"
        if job_state in _SCANNING_JOB_STATES:
            return "scanning"
        return "unavailable"

    if status == "scan_failed":
        return "failed"
    if status in {"blocked_suspicious", "quarantined"}:
        return "blocked"
    if status == "rejected_malicious":
        return "rejected"
    if status == "active":
        if _normalize(version_status) == _PUBLISHED_VERSION_STATUS:
            return "published"
        return "passed"

    # ``deleted`` (the listing query filters it, but a row that slipped
    # through must not render as anything but unknown), empty values, and any
    # status this code does not know.
    return "unavailable"


#: Which bucket each display state belongs to. Every state appears exactly
#: once, so the bucket counts always add up to the total.
BUCKETS: dict[str, frozenset[str]] = {
    "needs_action": frozenset({"blocked", "rejected", "failed", "unavailable"}),
    "in_progress": frozenset({"waiting", "scanning"}),
    "passed": frozenset({"passed", "published"}),
}

#: The order buckets are listed in: what needs you first, then what is moving,
#: then what is done.
BUCKET_ORDER: tuple[str, ...] = ("needs_action", "in_progress", "passed")

_STATE_TO_BUCKET: dict[str, str] = {
    state: bucket for bucket, states in BUCKETS.items() for state in states
}

#: The next step each display state offers. Only a rejected artifact has a
#: self-service fix (upload a fixed version); everything else that needs
#: action is a support conversation.
NEXT_ACTIONS: dict[str, str] = {
    "rejected": "upload_fixed_version",
    "blocked": "contact_support",
    "failed": "contact_support",
    "unavailable": "contact_support",
}

_NEXT_ACTION_NONE = "none"


def bucket_for(display: str) -> str:
    """The bucket a display state belongs to. Unknown states raise."""
    bucket = _STATE_TO_BUCKET.get(display)
    if bucket is None:
        raise ValueError(f"Unknown display state: {display!r}")
    return bucket


def next_action_for(display: str) -> str:
    """The next step a display state offers; ``none`` when there is none."""
    return NEXT_ACTIONS.get(display, _NEXT_ACTION_NONE)