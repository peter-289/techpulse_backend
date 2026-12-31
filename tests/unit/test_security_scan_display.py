"""The server's display-state decision, pinned value by value.

The security views render what the server decides: the artifact status
decides the outcome, the scan job's state only separates waiting from
scanning, and "published" additionally requires a published version. These
tests are the contract for that decision, in two directions:

1. the explicit table — every combination the task specifies, plus the
   awkward ones (a completed job behind a ``scan_pending`` artifact, the
   legacy ``submitted``/``running`` states, an upper-case status written by
   the aggregate-merge path);
2. the enum sweep — every ``ArtifactStatus``, ``ScanJobState`` and
   ``VersionStatus`` value must produce a decided state, so adding an enum
   member without teaching the mapping about it fails here instead of
   leaking an undefined value to the client.
"""

from __future__ import annotations

import pytest

from app.modules.scanning.domain.scan_job import ScanJobState
from app.modules.security.application.services.scan_display import (
    BUCKETS,
    BUCKET_ORDER,
    DISPLAY_STATES,
    bucket_for,
    display_state,
    next_action_for,
)
from app.modules.shared.enums import ArtifactStatus, VersionStatus

# --- the explicit table ---------------------------------------------------

UNDECIDED_CASES = [
    # (artifact status, job state, expected display state)
    ("scan_pending", None, "waiting"),
    ("scan_pending", "", "waiting"),
    ("scan_pending", "queued", "waiting"),
    ("scan_pending", "transferring", "scanning"),
    ("scan_pending", "scanning", "scanning"),
    ("scanning", None, "waiting"),
    ("scanning", "queued", "waiting"),
    ("scanning", "transferring", "scanning"),
    ("scanning", "scanning", "scanning"),
    # A job that already finished behind an artifact whose status has not
    # caught up is a combination this service cannot interpret; it reports
    # "unavailable" rather than guessing which of the two is true.
    ("scan_pending", "completed", "unavailable"),
    ("scanning", "completed", "unavailable"),
    ("scan_pending", "failed", "unavailable"),
    ("scan_pending", "cancelled", "unavailable"),
    # Legacy states from the first scanner integration: new jobs never enter
    # them, and a job parked in one is a job nobody is working on.
    ("scan_pending", "submitted", "unavailable"),
    ("scanning", "running", "unavailable"),
    # An unknown job state is unexpected, and unexpected is unavailable.
    ("scan_pending", "teleported", "unavailable"),
]

DECIDED_CASES = [
    ("scan_failed", None, None, "failed"),
    ("blocked_suspicious", None, None, "blocked"),
    ("rejected_malicious", None, None, "rejected"),
    # Quarantine is a security hold on an artifact that once passed: the
    # owner still has to act, so it renders like a blocked artifact.
    ("quarantined", None, None, "blocked"),
    # "published" needs the published version as well as the active artifact.
    ("active", None, "published", "published"),
    ("active", None, "draft", "passed"),
    ("active", None, "deprecated", "passed"),
    ("active", None, "revoked", "passed"),
    ("active", None, "archived", "passed"),
    ("active", None, None, "passed"),
    # The decided outcomes ignore the job state: the artifact status is the
    # authority, and a stale job row cannot resurrect a finished scan.
    ("scan_failed", "queued", "draft", "failed"),
    ("blocked_suspicious", "scanning", "published", "blocked"),
    ("rejected_malicious", "completed", "draft", "rejected"),
    ("active", "transferring", "published", "published"),
]

UNEXPECTED_CASES = [
    ("deleted", None, None, "unavailable"),
    ("", None, None, "unavailable"),
    (None, None, None, "unavailable"),
    ("something-else", "queued", "published", "unavailable"),
]


@pytest.mark.parametrize(
    ("artifact_status", "job_state", "expected"), UNDECIDED_CASES
)
def test_undecided_artifacts_separate_waiting_from_scanning(
    artifact_status, job_state, expected
) -> None:
    assert (
        display_state(
            artifact_status=artifact_status,
            scan_job_state=job_state,
            version_status="draft",
        )
        == expected
    )


@pytest.mark.parametrize(
    ("artifact_status", "job_state", "version_status", "expected"), DECIDED_CASES
)
def test_artifact_status_decides_the_outcome(
    artifact_status, job_state, version_status, expected
) -> None:
    assert (
        display_state(
            artifact_status=artifact_status,
            scan_job_state=job_state,
            version_status=version_status,
        )
        == expected
    )


@pytest.mark.parametrize(
    ("artifact_status", "job_state", "version_status", "expected"), UNEXPECTED_CASES
)
def test_unexpected_values_are_unavailable_not_guesses(
    artifact_status, job_state, version_status, expected
) -> None:
    assert (
        display_state(
            artifact_status=artifact_status,
            scan_job_state=job_state,
            version_status=version_status,
        )
        == expected
    )


def test_statuses_written_by_the_aggregate_merge_path_render_identically() -> None:
    """The merge path writes the enum *name* (upper case), the transition
    path writes the *value* (lower case). Both must land on the same state."""
    for value in (s.value for s in ArtifactStatus):
        assert display_state(
            artifact_status=value.upper(),
            scan_job_state=None,
            version_status=None,
        ) == display_state(
            artifact_status=value,
            scan_job_state=None,
            version_status=None,
        )


# --- the enum sweep --------------------------------------------------------


def test_every_artifact_status_produces_a_decided_state() -> None:
    for status in ArtifactStatus:
        state = display_state(
            artifact_status=status.value,
            scan_job_state="queued",
            version_status="published",
        )
        assert state in DISPLAY_STATES, f"{status} mapped to {state!r}"


def test_every_job_state_is_accounted_for_on_undecided_artifacts() -> None:
    """Queued waits, transferring/scanning scan, and everything else —
    including the legacy states — is decided, never left undefined."""
    for state in ScanJobState:
        decided = display_state(
            artifact_status="scan_pending",
            scan_job_state=state.value,
            version_status=None,
        )
        assert decided in {"waiting", "scanning", "unavailable"}, (
            f"job state {state} mapped to {decided!r}"
        )
    assert display_state(
        artifact_status="scan_pending",
        scan_job_state=ScanJobState.QUEUED.value,
        version_status=None,
    ) == "waiting"
    for state in (ScanJobState.TRANSFERRING, ScanJobState.SCANNING):
        assert display_state(
            artifact_status="scan_pending",
            scan_job_state=state.value,
            version_status=None,
        ) == "scanning"


def test_every_version_status_is_accounted_for_on_active_artifacts() -> None:
    for status in VersionStatus:
        state = display_state(
            artifact_status="active",
            scan_job_state=None,
            version_status=status.value,
        )
        assert state in {"published", "passed"}, f"{status} mapped to {state!r}"
    assert display_state(
        artifact_status="active", scan_job_state=None, version_status="PUBLISHED"
    ) == "published"


# --- buckets and next actions ----------------------------------------------


def test_buckets_match_the_specification() -> None:
    assert BUCKETS == {
        "needs_action": {"blocked", "rejected", "failed", "unavailable"},
        "in_progress": {"waiting", "scanning"},
        "passed": {"passed", "published"},
    }
    assert BUCKET_ORDER == ("needs_action", "in_progress", "passed")


def test_every_display_state_sits_in_exactly_one_bucket() -> None:
    covered: dict[str, int] = {}
    for bucket, states in BUCKETS.items():
        for state in states:
            covered[state] = covered.get(state, 0) + 1
    assert set(covered) == DISPLAY_STATES, (
        f"buckets cover {sorted(covered)}, expected {sorted(DISPLAY_STATES)}"
    )
    assert all(count == 1 for count in covered.values()), (
        f"a state sits in more than one bucket: {covered}"
    )


def test_bucket_for_is_total_and_rejects_unknown_states() -> None:
    for state in DISPLAY_STATES:
        assert bucket_for(state) in BUCKET_ORDER
    with pytest.raises(ValueError):
        bucket_for("teleported")


def test_next_actions_match_the_specification() -> None:
    expected = {
        "rejected": "upload_fixed_version",
        "blocked": "contact_support",
        "failed": "contact_support",
        "unavailable": "contact_support",
    }
    for state in DISPLAY_STATES:
        assert next_action_for(state) == expected.get(state, "none"), state