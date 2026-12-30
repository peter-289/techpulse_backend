# Artifact Entity Rewrite: Inspection Report

Status: **inspection completed; implementation decisions confirmed**

The implementation proceeded after the inspection. The confirmed decisions
were: remove all legacy lifecycle code, remove `UPLOADING`, treat legacy ACTIVE
artifacts as published, remove duplicate malware scan events, and introduce
`ArtifactLifecycleService`.

## 1. Call sites and current behavior

### `Artifact(...)` construction

| Location | Use |
|---|---|
| `app/modules/software_management/infrastructure/persistence/mappers/software_mapper.py:77` | Rebuilds an Artifact from `SoftwareArtifactModel`; currently maps id, version, storage key, hash, size, MIME type, filename, status, quarantine reason, and timestamps. |
| `app/modules/software_management/application/services/software_service.py:560` | Creates an uploaded artifact with `SCAN_PENDING`. |
| `tests/unit/test_software_service_defects.py:93` | Active artifact fixture. |
| `tests/unit/test_software_aggregate_events.py:53` | Aggregate event fixture. |
| `tests/unit/test_sms_lifecycle.py:26,96` | Lifecycle fixtures; the first uses `UPLOADING`, the second uses `ACTIVE`. |
| `tests/unit/test_scan_report_service.py:27` | Scan-report fixture. |
| `tests/integration/test_artifact_download_flow.py:116` | Active, published-download fixture. |

### Legacy Artifact methods

| Method | Call sites |
|---|---|
| `process_malware_scan_success` | `tests/unit/test_sms_lifecycle.py:43`; no production caller found. |
| `process_malware_scan_failed` | No caller found outside the entity definition. |
| `verify_integrity` | No caller found. It is documented as an untested gap in `docs/REVIEW.md` and `ARCHITECTURE.md`. |
| `soft_delete` | No Artifact caller found. Other `soft_delete` matches belong to category/software repositories. |

The current entity imports and consumes `MalwareScanSuccessEvent` and
`MalwareScanFailedEvent` directly. The required design removes this inbound
coupling.

## 2. Malware scan events

There are duplicate event definitions:

- `app/modules/software_management/domain/events/events.py`
- `app/modules/user/events.py`

Both define `MalwareScanSuccessEvent`, `MalwareScanFailedEvent`, factory
functions, and `MalwareScanRequestedEvent`.

Search found no production producer or consumer beyond the event definitions,
factory functions, and the current Artifact entity. The only test consumer is
`tests/unit/test_sms_lifecycle.py`, which calls the success event factory and
passes the event into the entity.

The event classes therefore appear to be unused legacy inbound commands. They
should not be deleted until the replacement lifecycle command path is present;
they can then be retained only as outbound events or renamed if they continue
to imply scanner input.

## 3. Aggregate and publication behavior

### `Software.add_artifact_to_version`

`app/modules/software_management/domain/entities/software.py:308` rejects
`DELETED` and `UPLOADING` artifacts, then delegates to `Version.add_artifact`.
It already allows pending scan states and documents that publication requires
ACTIVE artifacts.

### `Version.publish`

`app/modules/software_management/domain/entities/version.py:80` requires at
least one artifact and currently checks `artifact.status == ACTIVE` before
setting the version to `PUBLISHED`. It does not yet check `promoted_at`.

### `Version.is_downloadable`

It currently returns true for `PUBLISHED` and `DEPRECATED` versions only.
Artifact-level download code separately checks `ArtifactStatus.ACTIVE`.
The rewrite must add the `promoted_at` invariant to the Artifact entity and
make download code call `artifact.is_downloadable()`.

### Upload-time publication

`SoftwareService._process_artifact` creates artifacts in `SCAN_PENDING`.
No direct publication was found in that method. Existing `publish_version`
remains the aggregate publication path.

## 4. Persistence

### ORM model

`app/infrastructure/database/models/software.py:66` defines
`SoftwareArtifactModel` for `sms_artifacts`.

Current columns:

- `id`
- `version_id`
- `storage_key`
- `file_name`
- `content_type`
- `file_hash`
- `size_bytes`
- `status`
- `quarantine_reason`
- `created_at`
- `updated_at`

The model has no `scan_job_id` or `promoted_at`.

### Mapper

`app/modules/software_management/infrastructure/persistence/mappers/software_mapper.py`
is the Artifact reconstruction and persistence mapper:

- `_artifact_to_entity` assigns the persisted status during reconstruction.
- `_artifact_to_model` writes `entity.status.name` and the existing fields.

The mapper currently falls back unknown/missing Artifact statuses to `ACTIVE`,
which conflicts with fail-closed behavior and must be changed to a safe error or
safe non-downloadable state during the rewrite.

### Repository and concurrency

The software repository persists the aggregate through the mapper. No
Artifact-specific compare-and-set update was found in the inspected code.
The requested status CAS update and conflict error will require a repository
addition rather than only a mapper change.

### Existing database status counts

No database query was run. A configured database was not available during this
inspection, so existing row counts by Artifact status are unknown.
The migration/reporting step must record counts after the backfill.

## 5. API and download dependencies

Artifact status is exposed in:

- `app/modules/software_management/api/routers/software_router.py`
- `app/modules/software_management/api/presenters.py`

The router currently emits raw status values. No vendor-safe status-message
mapping was found, and `quarantine_reason` is not part of the reviewed
Artifact response construction.

`DownloadService` currently checks:

```python
if artifact.status is not ArtifactStatus.ACTIVE:
```

at `app/modules/software_management/application/services/download_service.py:122`.
This must become `artifact.is_downloadable()`.

## 6. Tests depending on old behavior

- `tests/unit/test_sms_lifecycle.py::test_sms_version_becomes_downloadable_only_after_scan_and_publish`
  constructs an `UPLOADING` artifact and activates it directly from the legacy
  success event. It must be rewritten for `SCAN_PENDING -> SCANNING -> ACTIVE`,
  a matching scan job, and a `promoted_at` timestamp.
- `tests/unit/test_sms_lifecycle.py` creates an `ACTIVE` artifact without
  `promoted_at`; it must be updated with a legacy/published timestamp.
- `tests/unit/test_scan_report_service.py` covers legacy report rows, not the
  new lifecycle state machine.
- `tests/integration/test_artifact_download_flow.py` constructs an `ACTIVE`
  artifact without `promoted_at`; it must add the invariant field.
- `tests/unit/test_software_service_defects.py` uses an `ACTIVE` fixture and
  will need the new invariant field.
- `tests/unit/test_software_aggregate_events.py` uses an Artifact fixture and
  must be checked for the new constructor requirements.
- `tests/unit/test_artifact_streaming.py` and download-service tests depend on
  the old streaming path; they are outside this entity rewrite but will need
  `is_downloadable()` compatibility updates.

No existing test covers `verify_integrity`, stale scan jobs, activation paths,
sanitization, promotion invariants, or Artifact identity equality.

## 7. Status assignment audit

Direct Artifact status assignments found:

- `artifact.py`: current entity methods assign `ACTIVE`, `QUARANTINED`, and
  `DELETED`.
- `software_mapper.py`: mapper writes the ORM status and reconstructs the
  entity status. This is the permitted repository rebuild/persistence path.
- `software_service.py`: constructor argument `status=SCAN_PENDING`; this is
  construction, not mutation.

Other `.status =` matches in the repository belong to Software, Version, User,
or unrelated entities. No direct mutation of an existing Artifact status was
found outside `artifact.py`.

## 8. Resolved decisions

1. `UPLOADING` was removed from the lifecycle and the old test fixture now uses
   `SCAN_PENDING`.
2. Legacy ACTIVE rows are assumed to be in published storage. The migration
   backfills `promoted_at = COALESCE(scan_completed_at, updated_at)`.
3. Duplicate legacy malware event definitions and factories were removed from
   both event modules. Lifecycle results now arrive through service commands.
4. `ArtifactLifecycleService` was introduced as the only application boundary
   for Artifact transitions.
5. Alembic is present and configured. No live database was available for
   runtime row counts or upgrade/downgrade execution.

## 9. Proposed next implementation slice after approval

1. Add `ActivationPath`, new fields, constructor validation, sanitized reasons,
   strict transition methods, hash verification, and identity equality.
2. Update the mapper and ORM model.
3. Update Version publication checks and DownloadService.
4. Replace the test that feeds inbound malware events into the entity.
5. Add the additive migration and lifecycle-service boundary.

