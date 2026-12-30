# Software Management Module — Reference Architecture

## 1. What this document is

This is the reference architecture for the `software_management` bounded context.
It records the structure, layer boundaries, aggregate design, port contracts and
error mapping **as they are implemented today**, so that a change can be checked
against something real.

It is not a design document for a future state. It was, and that is why it was
wrong: between the last substantive edit to this file and Phase 9a it had drifted
from the code in roughly forty places across nineteen sections — wrong
directory tree, wrong protocol names, wrong method signatures, an event named
`SoftwareCreated` that does not exist, a `Storage` port described with a method it
has never had, a quality gate requiring `mypy --strict` in a project where mypy is
not installed, and a section describing as future work a search implementation
that had already shipped. Phase 1 of the DDD refactor recorded the first four
divergences and said the document should be corrected "against something real in
Phase 9a". This is that correction.

**How to read it.** Every claim describes the code. Anything that does not exist
yet is confined to sections explicitly marked *(not implemented)*, and those
sections are checked too: `tests/architecture/test_architecture_doc_matches_code.py`
fails if a name listed as not implemented has since appeared, so a target cannot
quieten into a claim.

**What this document is not.** It is not a substitute for
`docs/REVIEW.md` (the phase-by-phase record of why each refactor decision was
made) or `docs/adr/` (one immutable file per decision). Where this document says
*why* something is the way it is, those are the sources; where it says *what*, that
is here and is checked.

The invariant for every change to this context remains: **the HTTP API — paths,
methods, status codes, request and response bodies — does not change** unless the
change is called out as a contract change and justified.

---

## 2. Directory structure

```
software_management/
├── ARCHITECTURE.md
├── __init__.py                     lazy re-exports of four services + the algorithm
├── dependencies.py                 composition root for this context
│
├── api/
│   ├── __init__.py
│   ├── errors.py                   http_error(): domain error -> HTTPException
│   ├── presenters.py               software_item(), version_item(), _category()
│   └── routers/
│       ├── __init__.py
│       ├── software_router.py        17 routes, prefix /api/v1/software-management
│       ├── software_admin_router.py  3 routes, prefix /api/v1/admin/software
│       └── category_router.py        7 routes, prefix /api/v1/categories
│
├── application/
│   ├── __init__.py
│   ├── ports/
│   │   ├── __init__.py
│   │   └── clock.py                Clock protocol — one method, no caller
│   └── services/
│       ├── __init__.py
│       ├── software_service.py
│       ├── artifact_lifecycle_service.py
│       ├── category_service.py
│       ├── download_service.py
│       ├── search_service.py
│       └── search_algorithm.py
│
├── domain/
│   ├── entities/
│   │   ├── __init__.py
│   │   ├── software.py
│   │   ├── version.py
│   │   ├── artifact.py
│   │   └── category.py
│   ├── events/
│   │   ├── __init__.py
│   │   └── events.py
│   ├── value_objects/
│   │   ├── __init__.py
│   │   └── value_objects.py
│   ├── ports/
│   │   ├── artifact_upload.py
│   │   ├── download_signer.py
│   │   ├── event_publisher.py
│   │   ├── notification_sender.py
│   │   ├── scan_queue.py
│   │   ├── storage.py
│   │   ├── unit_of_work.py
│   │   └── repositories/
│   │       ├── software_repository.py
│   │       ├── category_repository.py
│   │       └── artifact_repository.py
│   ├── policies/
│   │   └── software_access_policy.py
│   └── exceptions.py
│
├── infrastructure/
│   ├── persistence/
│   │   ├── mappers/
│   │   │   ├── __init__.py
│   │   │   └── software_mapper.py
│   │   └── repositories/
│   │       ├── sqlalchemy_software_repository.py
│   │       └── category_repo.py
│   └── time/
│       ├── __init__.py
│       └── clock.py                SystemClock
│
└── schema/
    ├── __init__.py
    ├── software_schema.py
    └── category_schema.py
```

Four things about this tree that are easy to get wrong:

**The composition root is at the context root, not under `api/`.**
`dependencies.py` is 123 lines of FastAPI providers. ADR 0001 rejected
per-module `api/dependencies.py` in favour of one shared container, and ADR 0011
split that container by ownership instead — the concern stayed one, the file did
not. Three providers with no owning context (`get_db`, `get_redis`,
`get_unit_of_work`) stayed in `app/modules/shared/dependencies.py`.

**The ORM models are not in this context.** They are shared, at
`app/infrastructure/database/models/` (`SoftwareModel`, `SoftwareVersionModel`,
`SoftwareArtifactModel`, `CategoryModel`). There is no
`infrastructure/persistence/models/` here, and there is not meant to be: a context
that owned its tables could not share a `Base.metadata` with another one.

**The adapters for storage and signing are shared.** They live at
`app/infrastructure/storage/s3_storage.py` (the S3 adapter and its three
split-port views) and
`app/infrastructure/storage/hmac_download_signer.py`. Only `SystemClock` and the
repositories are inside the context. The generation-1 filesystem adapter, the
upload stager and the local heuristic malware scanner were removed when
generation 2 became the only storage generation; the scanning clients live in
the scanning module's own `infrastructure/`, unwired (see §8.3).

**`domain/` and `infrastructure/` have no `__init__.py`.** They are importable as
namespace packages, and every other subpackage has one. The practical consequence
is that `pkgutil.walk_packages(app.__path__)` walks straight past both, so any
tooling built on it silently sees half this context. A whole-codebase audit in
  Phase 9a reported "clean" for exactly this reason. The guard test for this
  document walks the filesystem for the same reason.

---

## 3. Layer responsibilities and dependency rules

### 3.1 Dependency direction

```
api  ──▶  application  ──▶  domain  ◀──  infrastructure
                                ▲
                                │
                         (ports only)
```

- **API** depends on Application, Schema, and FastAPI.
- **Application** depends on Domain (entities, value objects, ports, exceptions,
  policies, events).
- **Domain** depends on **nothing** from the project or external frameworks, with
  one documented exception: the shared kernel (`app.modules.shared.enums`,
  `app.modules.shared.events`, `app.modules.shared.root_aggregate`,
  `app.exceptions.exceptions`). Rule R2 permits the shared kernel specifically;
  see §3.4.
- **Infrastructure** depends on Domain (implements Domain ports) and external
  libraries (SQLAlchemy, etc.).

This is not a convention here, it is a gate. `tests/architecture/layer_rules.py`
parses the import graph of `app/` with `ast` and evaluates eight rules. The
`violations` list in `tests/architecture/ratchet.json` is empty and must stay
empty — an entry there would mean a rule that can be broken, and
`test_the_ratchet_is_still_empty` fails if one appears.

**All eight rules pass.** Phase 9a drained the ratchet; the scanning relay and
the security scan views landed afterwards and briefly put four rules into
violation (cross-context domain imports, application services on the ORM and
`app.core`). Phase 12 cleared that debt without allowlisting any of it, using
the pattern `revalidate_access_token`'s docstring had anticipated —
capability-shaped ports owned by the consuming context:

```console
$ python -m tests.architecture.layer_rules
[ok] R1..R8 — all eight rules, zero violations, empty ratchet
```

The shapes that cleared it, recorded because they are the template for the next
cross-context need:

- **scanning** declares its own read port (`QuarantineReadPort`) instead of
  importing `software_management`'s `QuarantineStore`, and its own exceptions
  and repository port (`IScanJobRepository`) instead of borrowing another
  context's;
- **software_management** asks for scanning through a primitive-shaped
  `ScanJobQueue` port; the scanning context's `ScanJobIntake` satisfies it
  structurally, and only the composition root names both sides;
- **security's** scan views and admin overview hold their own ports
  (`ArtifactDirectory`, `ScanStateDirectory`, `SecurityOverviewRepository`);
  the adapters live in `app/infrastructure/projections` and
  `security/infrastructure`, which R2 admits as port readers;
- **authentication** types its email queue as its own `AuthenticationEmailQueue`
  port and receives its token-expiry value from the composition root instead of
  reading `app.core`.

Run `python -m tests.architecture.layer_rules` directly for the full report.

Three supplementary tests exist because the eight rules do not classify every
file:

- `test_public_http_surface.py` pins the method, path and declared success status
  of every route, so moving one between contexts is a test failure rather than a
  client's problem.
- `test_request_path_has_no_orm_models.py` covers the identity-resolution path
  and asserts codebase-wide that no `*router*.py` imports an ORM model. The
  dependency modules sit at a context root, which R5 (keyed on `_service.py`) and
  R6 (keyed on router filenames) do not classify at all.
- `test_ports_have_no_silent_defaults.py` covers a failure mode no import rule can
  see — see §5.4.

### 3.2 API layer

Responsible for:
- FastAPI route definitions
- Request validation (Pydantic schemas, in `schema/`)
- Authentication and authorization extraction
- Pagination, filtering, sorting
- HTTP response mapping

Must never contain business logic, orchestration, or repository calls.

**One known violation, and it is not a rule violation.** `category_router.py:33`
defines its own `get_unit_of_work` and `get_category_service`, duplicating
`dependencies.py:78` and `shared/dependencies.py:53`, and constructs the concrete
`UnitOfWork` itself. Five routers do this in total — `auth_router`,
`user_router`, `resources_router`, `category_router`, `support_chat_router` — and
it is the largest remaining instance of the pattern the composition-root split was
meant to remove. Recorded in `docs/REVIEW.md`, Phase 9a, "Left alone
deliberately".

### 3.3 Application layer

Responsible for:
- Use-case orchestration
- Transaction boundaries (Unit of Work)
- Authorization policy enforcement
- Domain command execution
- Domain event dispatching
- Cross-aggregate coordination

Must never import SQLAlchemy models, FastAPI types, or filesystem APIs. This is
R4, R5 and R8, and all three pass.

Two qualifications:

**`application/ports/clock.py` is a port in the application layer, and nothing
uses it.** `Clock` is a one-method protocol (`now()`) with `SystemClock`
implementing it under `infrastructure/time/`. No service takes a clock; every
timestamp in this context comes from `datetime.now()` at the point of use, and
`tests/` imports neither. A clock is arguably a domain concept, but the boundary
rules classify `application/ports/` as application, so the placement is at least
consistent with what is enforced. What is not consistent is a port with no
injector and no consumer: it is a seam for a change nobody has made. Recorded in
`docs/REVIEW.md`, Phase 9a.

**Event dispatching happens on one write path out of five.** `SoftwareService`
dispatches after commit in `_persist_version_with_artifacts` only.
`update_pricing`, `deprecate_version`, `revoke_version` and
`DownloadService.record_download` each record events that reach no publisher. See
§11.

### 3.4 Domain layer

Responsible for:
- Business invariants
- Aggregate consistency rules
- Entity behaviour
- Value object validation
- Domain event definitions
- Policy definitions
- Port (interface) definitions for external dependencies

Zero dependencies on FastAPI, SQLAlchemy/ORM frameworks, Pydantic, HTTP libraries,
filesystem APIs or cloud SDKs — R1 and R3 enforce this.

The domain does import the shared kernel: `app.modules.shared.enums` for
`SoftwareStatus`, `SoftwareVisibility`, `AccessType`, `VersionStatus` and
`ArtifactStatus`; `app.modules.shared.events` for the `DomainEvent` base;
`app.modules.shared.root_aggregate` for `AggregateRoot`; and
`app.exceptions.exceptions` for a few base types. These are deliberate, and R2
treats `app/modules/shared/**` and `app/exceptions/**` as belonging to no bounded
context, so a context importing them is importing itself. A previous version of
this document claimed the domain imports "only `stdlib`, `uuid`, `datetime`,
`typing`", which was false and would have been a rule if it were true.

R2's refinement is narrow and worth stating: `app/infrastructure/**` and
`app/modules/shared/**` may import another context's `domain.ports` and **nothing
else** — not its entities, not its value objects. That is what allows the shared
`UnitOfWork` adapter to satisfy five contexts' ports while keeping contexts
isolated from each other. Enforced by `test_r2_permits_ports_but_never_entities`.

### 3.5 Infrastructure layer

Responsible for:
- Persistence (ORM models, repository implementations, mappers)
- Storage backends
- Cryptographic signing
- Domain event delivery

**Implemented here:** `SQLAlchemySoftwareRepository`, `CategoryRepository`,
`software_mapper.py`, `SystemClock`, `S3Storage` (and its three split-port
views), `HmacDownloadUrlSigner`, `LoggingDomainEventPublisher`.

*(not implemented)* Storage backends other than S3-compatible object storage;
signing schemes other than HMAC (presigned direct-from-store URLs are
implemented in the adapter but wired into no flow — see §8.2); any scanner
client wired into the relay (§8.3); any notification adapter. See §8.

### 3.6 Schema layer

Responsible for transport models, input validation, output serialization and
OpenAPI hints. `software_schema.py` (101 lines) and `category_schema.py` (57
lines, which uses the generic `OffsetPage[T]` from `app/modules/shared/pagination.py`).

Must never contain business logic. One of them does something adjacent: the
`CategoryResponse.from_domain` classmethod takes a domain `Category`, so the
response model knows the entity it renders. That is the correct direction of
knowledge (the schema reads the domain, never the reverse) and it keeps
`category_router` from assembling response dictionaries by hand, but it means the
transport shape and the aggregate are wired together at the class level, which is
what the previous version of this document claimed happened through `slug`
validation constraints — a claim about a field that does not exist on this schema.
The bounds that do exist are transport bounds: `name` is 1–100 characters and
`description` at most 500, on the request models only, and `CategoryService`
validates independently.

---

## 4. Aggregate boundaries

### 4.1 `Software` (aggregate root)

Extends `AggregateRoot` (`app/modules/shared/root_aggregate.py`), which supplies
`_record_event`, `has_events`, `pending_events` and `pull_events`. The entity does
not define those itself.

**Fields:** `id`, `name`, `description`, `owner_id`, `category_id`,
`status`, `visibility`, `access_type`, `price` (a `Money` value object, not an
int), `versions`, `download_count`, `_events`, `created_at`, `updated_at`,
`deleted_by`, `deleted_at`.

Note that deletion is tracked by `deleted_by`/`deleted_at` pairs, not a flag.

**Invariants actually enforced:**

- An archived or deleted software accepts no state-changing command.
  `_ensure_modifiable` raises `InvalidStateTransitionError` for `DELETED` and
  `ARCHIVED`. It does **not** require `ACTIVE` — `DRAFT` is modifiable, and has to
  be, or nothing could ever be published. (The error message says "Software must
  be ACTIVE to be modifiable", which is not what the code does. The message is
  wrong; the behaviour is right.)
- A semantic version cannot be added twice (`add_version`), and a version belonging
  to another software cannot be attached.
- `update_pricing` normalises a negative price to zero rather than rejecting it.

**Invariants claimed but not enforced:** `download_count` is documented as
"cumulative; never negative" and nothing guards it. `increment_download_count` adds
one, and the only way to reach a negative count is a bug elsewhere. The claim is
recorded here as a claim, not as a fact.

**Behaviour:**

| Method | Notes |
|---|---|
| `create(*, name, description, owner_id, category_id=None, visibility=PUBLIC, price_cents=0, currency="KES")` | Factory. Derives `access_type` from the price: `FREE` at zero, `PURCHASE_REQUIRED` above it. Records no event. |
| `rename(name)` | Records no event, though `SoftwareRenamedEvent` exists. |
| `update_description(description)` | Records no event, though `SoftwareDescriptionUpdatedEvent` exists. |
| `update_pricing(*, price_cents, currency)` | Records `SoftwarePriceUpdatedEvent`. Does **not** update `access_type`. |
| `change_visibility(visibility)` | Records `SoftwareVisibilityUpdatedEvent`. Not called by any service. |
| `change_access_policy(access_type)` | Records `SoftwareAccessPolicyUpdatedEvent`. Not called by any service — so `access_type` can only ever be set at creation. |
| `publish()` / `archive()` / `restore()` | Record `SoftwarePublishedEvent` / `SoftwareArchivedEvent` / `SoftwareRestoredEvent`. None is called by any service. |
| `mark_deleted(*, actor_id)` | Records `SoftwareDeletedEvent`. There is no `marked_at` parameter; the timestamp is `now`. Not called by any service. |
| `add_version(version)` | Records `VersionAddedEvent`. |
| `add_artifact_to_version(*, version, artifact)` | Attaches and records `ArtifactAddedToVersion`. This is the method the upload path uses. |
| `publish_version` / `deprecate_version` / `revoke_version` / `remove_version` | Each takes a `version_id`, each records an event. |
| `increment_download_count()` | Records `SoftwareDownloadedEvent`. Calls `_ensure_modifiable`, so a download against archived software raises. |
| `get_version(id)` / `get_version_by_semver(semver)` | Queries. Both raise `SoftwareNotFoundError` on a miss, not `VersionNotFoundError`. |
| `latest_downloadable()` / `latest_version()` / `published_versions()` | Queries. |

**Intent-revealing queries:** `is_owned_by(actor_id)`, `is_public()`,
`is_active()`, `is_archived()`, `is_deleted()`, `requires_payment()`,
`has_versions()`, `has_downloadable_versions()`, `is_publicly_visible()`.

`is_publicly_visible()` is a compatibility shim that combines visibility and
status. It is the one method here whose reason for existing is historical rather
than conceptual.

### 4.2 `Version` (entity inside the Software aggregate)

Not an `AggregateRoot`; it records no events of its own — every event naming a
version is recorded by `Software`, because the aggregate root owns the event
stream.

**Fields:** `id`, `software_id`, `number` (a `SemVer`), `release_notes`, `status`,
`lock_version`, `download_count`, `published_at`, `created_at`, `updated_at`, and
`_artifacts` — a **collection**, exposed read-only as the `artifacts` property.
A version can carry several artifacts, not one reference.

**Invariants:**

- Publishing requires at least one artifact and requires every artifact to be
  `ACTIVE`; otherwise `MalwareScanPendingError`. This is what makes the scanner
  load-bearing rather than advisory.
- A revoked version cannot be published.
- `publish()` on an already-published version is a no-op rather than an error.
- Only `PUBLISHED` or `DEPRECATED` versions are downloadable (`is_downloadable`).
- `_touch()` also increments `lock_version`, which is optimistic locking that
  nothing currently checks.

**Behaviour:** `add_artifact(artifact)`, `remove_artifact(artifact_id)`,
`publish()`, `deprecate()`, `revoke()`, `record_download()`, `is_published()`,
`is_downloadable()`.

### 4.3 `Artifact` (entity inside the Version aggregate)

An entity inside the Version aggregate. Scan results are application commands
handled by `ArtifactLifecycleService`; the entity never consumes scanner events.

**Fields:** `id`, `version_id`, `storage_key`, `sha256`, `size_bytes`,
`mime_type`, `filename`, `status`, `quarantine_reason`, `scan_provider`,
`scan_reference`, `scan_completed_at`, `scan_job_id`, `promoted_at`,
`created_at`, `updated_at`.

**Invariants:** an artifact can become downloadable only after a verified
promotion; `ACTIVE` always has `promoted_at`; scan results must match the
current scan job; checksum verification is strict and constant-time; `DELETED`
is terminal.

**Behaviour:** `verify_hash_matches`, `mark_scanning`, `block_suspicious`,
`reject_malicious`, `fail_scan`, `activate`, `reset_for_rescan`, `quarantine`,
`release_quarantine`, and `soft_delete`.

### 4.4 `Category` (a typed record, not an aggregate root)

This is the honest description. `Category` is a mutable slots dataclass, **not** a
frozen one and **not** an `AggregateRoot`, and it records no events. The previous
version of this document called it an aggregate root with a `soft_delete()` method
and two invariants; all three of those claims were wrong.

**Fields:** `id`, `name`, `description`, `deleted_at`, `created_at`,
`updated_at`. Deletion is a nullable timestamp, and `is_deleted()` is a method.

**Behaviour:** `create(*, name, description=None)`, `rename(name)`,
`update_description(description)`, `mark_deleted(*, marked_at=None)`, `restore()`,
`is_deleted()`. `mark_deleted` normalises the name and refuses to act on a deleted
category.

**The two invariants are enforced elsewhere**, and the placement matters more than
the placement claim did:

- *Name uniqueness (case-insensitive)* is enforced by `CategoryService` (which
  raises `DuplicateCategoryError`) and backed by a database check in
  `category_repo.py`. It cannot live in the aggregate, because uniqueness is a
  property of the set and the aggregate only ever holds one member of it.
- *A category with assigned software cannot be deleted* is enforced by
  `CategoryService.delete` via `count_software`, raising `CategoryInUseError`.

---

## 5. Repository boundaries

### 5.1 Port definitions

Ports live in `domain/ports/repositories/`. They are `Protocol`s, and they are
**`I`-prefixed**: `ISoftwareRepository`, `ICategoryRepository`,
`ArtifactRepository`. The previous version of this document called the first two
`SoftwareRepository` and `CategoryRepository`, which collided with the concrete
`CategoryRepository` and obscured the fact that three different things in this
context are called "Category repository" in three different roles.

```python
class ISoftwareRepository(Protocol):
    async def save(self, software: Software) -> None: ...
    async def get(self, software_id: UUID) -> Software | None: ...
    async def get_for_update(self, artifact_id: UUID) -> Software | None: ...
    async def save_artifact_transition(self, artifact: Artifact, *, expected_status: str) -> None: ...
    async def has_purchase(self, *, software_id: UUID, user_id: UUID) -> bool: ...  # raises; see §5.4
    async def list_marketplace(self, *, limit: int = 50, offset: int = 0) -> list[SoftwareCard]: ...
    async def list_all(self, *, limit: int = 100, offset: int = 0) -> list[Software]: ...  # raises; see §5.4
    async def list_owned(self, owner_id: UUID, *, limit: int = 50, offset: int = 0) -> tuple[list[OwnedSoftwareCard], int]: ...
    async def summary_owned(self, owner_id: UUID) -> tuple[int, int, int, int]: ...
    async def list_artifacts(self, *, viewer_id: UUID, limit: int = 50, software_id: UUID | None = None,
                             version_id: UUID | None = None, artifact_id: UUID | None = None,
                             status: str | None = None, search: str | None = None) -> list[ArtifactBrowserItem]: ...
    async def soft_delete(self, software_id: UUID) -> None: ...
    async def search_candidates(self, query: str | None = None, *, category_id: UUID | None = None,
                                tags: list[str] | None = None, limit: int = 500) -> list[Software]: ...
```

```python
class ICategoryRepository(Protocol):
    async def get(self, category_id: UUID) -> Category | None: ...
    async def save(self, category: Category) -> Category: ...   # returns the entity
    async def exists(self, name: str) -> bool: ...
    async def find_by_name(self, name: str) -> Category | None: ...
    async def rename(self, category_id: UUID, name: str) -> None: ...
    async def soft_delete(self, category_id: UUID) -> None: ...
    async def restore(self, category_id: UUID) -> None: ...
    async def list_categories(self, *, limit: int, offset: int, include_deleted: bool) -> tuple[list[Category], int]: ...
    async def count_software(self, category_id: UUID) -> int: ...
```

```python
class ArtifactRepository(Protocol):
    async def get(self, artifact_id: UUID) -> Artifact | None: ...
    async def save(self, artifact: Artifact) -> None: ...
```

Two of these need their real state stated rather than a signature:

**`ArtifactRepository` is orphaned.** No class implements it and nothing calls it.
`SoftwareManagementUnitOfWork` deliberately omits `artifact_repo`, on the
reasoning that an artifact has no independent lifecycle — it is only ever reached
through its version. The port is a leftover from before that decision, and §10.1
of the previous document described a unit of work that had this property.

**`has_purchase` has no data source.** The purchase table was removed with the
`billing` module, so there is no purchase to record and therefore no buyer to find.
`SQLAlchemySoftwareRepository` answers `False` explicitly. This was not always so,
and the reason it matters is in §5.4.

### 5.2 Implementation rules

- Implementations live in `infrastructure/persistence/repositories/`.
  `category_repo.py` breaks the `*_repository.py` filename convention; the class
  inside it is `CategoryRepository`, which does not break the *class* convention
  because there is no `SQLAlchemyCategoryRepository` anywhere — the name in the
  previous version of this document had never existed.
- Repositories translate between domain entities and ORM models via mappers.
- Repositories raise **domain exceptions** and never let a `SQLAlchemyError`
  escape. Every statement in both repositories is wrapped. This is deliberately
  the repository's job and not the application service's: a service that caught
  `SQLAlchemyError` would be a second place to forget the mapping, and R8 forbids
  the import.
- Repositories never dispatch events, generate URLs, or contact storage.

### 5.3 Mappers

`software_mapper.py` (196 lines) is a set of module **functions**, not a class:
`software_to_entity`, `software_to_model`, and the private
`_version_to_entity` / `_version_to_model` / `_artifact_to_entity` /
`_artifact_to_model`, with `_version_status` and `_artifact_status` translating
between ORM strings and domain enums.

`Category`'s two mapper functions, `_category_to_model` and
`_category_to_entity`, are **inlined in `category_repo.py`** rather than living in
a mapper module. That contradicts §17.5's own argument for mappers, and it is
recorded as a known inconsistency rather than described as if it were the design.

The mapper's own docstring cites §5.3 of this document, which is why an inaccurate
description of it was worth correcting rather than leaving to rot.

### 5.4 A port member with no implementation is a default value, not an error

`SQLAlchemySoftwareRepository` subclasses its port explicitly:

```python
class SQLAlchemySoftwareRepository(ISoftwareRepository):
```

A `Protocol` subclass that is not itself a protocol is an ordinary class, so it
**inherits the port's method bodies**. A port member written as `...` is therefore
answered on any implementation that forgot to write it — quietly, at the first
call, with a traceback pointing at the port.

`has_purchase` was never implemented. It returned `None` for every user. `None` is
falsy, and a falsy `None` is indistinguishable from a real answer, so every
purchase check in the codebase answered "this user bought nothing" with no sign
that the question had gone unasked. Three call sites consumed it: two in
`SoftwareService` (`download_url`, `download_artifact_url`) and one in
`DownloadService.create_download_url`, plus a fourth in the router.

The answer was accidentally correct — nobody can be a buyer, because nothing can
record a purchase — which is the dangerous part. A wrong answer that nothing can
distinguish from a right one is worse than a loud failure, because it survives
until the day the second one stops being true.

Phase 9a fixed it in two halves. The port's `has_purchase` now raises rather than
defaulting, so a forgotten override is loud; and the repository states `False`
explicitly, at the adapter that owns the knowledge of why. A guard
(`tests/architecture/test_ports_have_no_silent_defaults.py`) sweeps every
explicit port subclass in `app/` and fails if one inherits a member whose port
still has an ellipsis body.

The sweep found exactly one such case across `app/`, so this is an isolated defect
and not a systemic one. `DownloadService` also had a `hasattr(repo,
"has_purchase")` guard around the call, which never once returned `False` — the
attribute was always inherited, so the guard was dead code that looked like
defensive programming. Removed.

The port already had the right shape for this before Phase 9a: `Clock.now` in the
same context raises `NotImplementedError` rather than `...`. `has_purchase` now
matches it.

---

## 6. Application service boundaries

### 6.1 `SoftwareService`

Constructor takes `unit_of_work`, `quarantine_store`, `download_service`,
`category_service`, `event_publisher`, `scan_job_queue` and
`upload_max_size_bytes` — ports, sibling services and a value, and no concrete
adapter. The malware-scanner parameter it used to carry is gone: scanning is
asynchronous now (§8.3), so the upload path queues a durable scan job through
the `ScanJobQueue` port (§7) instead of calling a scanner — and the port names
identifiers and hashes, never the scanning context's types (R2).

Coordinates: `list_visible`, `list_all`, `get`, `list_versions`, `get_version`,
`list_artifacts`, `summary_for_user`, `upload_package`, `upload_version`,
`update_pricing`, `require_owner`, `download_url`, `download_artifact_url`,
`deprecate_version`, `revoke_version`, `archive_version`, `review_admin`,
`has_purchase`.

Upload commits the artifact aggregate and one durable `ScanJob` per artifact in
a single unit of work (§10); publication is never performed by the upload path.
`ArtifactLifecycleService` (§6.5) owns every artifact state transition after
that.

**It does not orchestrate visibility, archive, restore, delete or publish.** The
aggregate has `change_visibility`, `archive`, `restore` and `mark_deleted`, and no
service calls any of them, because no route exposes them. The previous version of
this document listed all of them as responsibilities. What the aggregate offers and
what the API exposes are different sets, and only the second one is a product
decision.

It also exposes a `repository` property **with a setter** that installs a test
override. `software_router.py:336` uses it to build a `SearchService` from the
service's own repository — a service reaching into a sibling service's dependency.
Recorded in `docs/REVIEW.md` as part of the Phase 9a findings.

### 6.2 `CategoryService`

Takes only a unit of work. Methods: `create`, `rename`, `update_description`,
`delete`, `restore`, `get`, `find_by_name`, `list_categories`. Enforces name
uniqueness and the in-use check (§4.4), and logs its own operations — it is the
only service in the context that does.

### 6.3 `DownloadService`

Takes a unit of work, a `DownloadSigner` and a `PublishedStore`.

| Method | Role |
|---|---|
| `create_download_url(*, software_id, version_number, user_id)` | Loads the software, resolves the version, requires it to be downloadable and to carry exactly one artifact, authorizes, signs, then records the download. |
| `create_artifact_download_url(*, software_id, version_number, artifact_id, user_id)` | Authorizes a single-artifact download and signs it. Takes identifiers rather than a resolved `Artifact` so the authorization cannot be skipped by handing it an entity; it re-reads the aggregate and enforces the same rules as `create_download_url` rather than trusting the caller's copy. |
| `verify_token(*, storage_key, expires, token, method)` | Delegates to the signer and translates its verdict into a domain error: `ExpiredDownloadTokenError` (410) when the signature is authentic but lapsed, `InvalidDownloadTokenError` (403) for anything else. Performs **no** authorization — this endpoint has no session, so the token is the credential. |
| `record_download(*, software_id, version_id=None)` | Opens a write transaction, increments the software's and the version's counters, saves. |
| `read_file(*, storage_key)` | **This is where the storage→domain translation in §12.4 actually happens.** It is not in the previous version of this document, which described that mapping as infrastructure's job. Opens through the `PublishedStore` — quarantine is not reachable from here — and returns a closable handle; the router streams it and closes it, so the body is never held in memory. |

**Authorization is weaker than §6.3 of the previous document claimed.** The check
is `not is_public() and not is_owned_by() and not has_purchase()`, so public
software needs no authorization at all. The class that encodes the fuller rule,
`SoftwareAccessPolicy.ensure_can_download`, is never called from production code
(§14).

`record_download` does **not** pull or dispatch events, though the previous
version of this document said it did. It also calls `version.record_download()`
as well as the software-level counter.

### 6.4 The download is two routes, not one

```
GET /api/v1/software-management/{software_id}/versions/{version}/artifacts/{artifact_id}/download
    authenticated ── abuse guard ── authorize ── record ── sign ── 307
                                          │
                                          ▼
GET /api/v1/software-management/storage/download/{storage_key:path}?expires=&token=
    verify ── open through PublishedStore ── stream ── close
```

The first is the authorized half and it requires a session. The second serves the
bytes and deliberately does **not**: the HMAC token is its credential, and it is
short-lived and bound to the key, the method and its own expiry, so it cannot be
pointed at a different artifact or replayed later. Nothing authorizes twice —
`SoftwareService` and `DownloadService` both refuse before signing, and that is a
defence in depth, not two rules.

**These are different things and the distinction has to be held to:**

| | Storage key | HTTP route |
|---|---|---|
| Is | a logical identifier, relative to the store's root | a URL path |
| Looks like | `software/{sid}/versions/{vid}/{aid}` | `/api/v1/software-management/storage/download/…` |
| Who resolves it | the storage adapter, after key validation | FastAPI, from `SIGNED_DOWNLOAD_ROUTE` |
| Reaches the client | only as the signed path tail | yes |

The key is a `:path` tail, so its `/` separators stay unencoded and each segment
is escaped individually. `quote(storage_key, safe="")` — which is what this
context used — collapsed the key into one opaque segment, so the route matched a
different key than the one that had been signed.

The two route descriptions live in one constant, `SIGNED_DOWNLOAD_ROUTE`, asserted
against the router's own prefix at import. They were previously two independent
settings — the router's literal, and an environment variable defaulting to `""` —
and nothing could make them agree. That, not the string concatenation around
them, is why the redirect 404'd: `f"{backend_url}/{download_path.strip('/')}/{key}"`
with an empty `download_path` emitted `http://host//software/…`, and even with a
correct path it would have pointed at a route that only exists because the router
declares it.

The constant sits in `domain/ports/download_signer.py` rather than beside either
of the two things that have to agree about it. The signer must build URLs for the
route and the router must declare it, so defining it in either leaves the other
importing across a layer it should not — infrastructure from the API, or the API
from infrastructure. On the port it is read inward by both, alongside
`SIGNED_DOWNLOAD_METHODS`, which is the rest of the same contract.

### 6.5 `ArtifactLifecycleService`

The sole application boundary for `Artifact` state transitions. Every command —
`mark_scanning`, `block_suspicious`, `reject_malicious`, `apply_verdict`,
`mark_scan_failed`, `activate`, `reset_for_rescan`, `quarantine`,
`release_quarantine`, `soft_delete` — loads the aggregate under a row lock
(`get_for_update`), applies the entity's transition, and persists it with
compare-and-set semantics (`save_artifact_transition`, expected status from the
read), so two workers finishing the same scan cannot both activate an artifact.
Transitions that repeat the current status for the same scan job are idempotent
no-ops; everything else goes through the entity's transition rules, which refuse
invalid states and mismatched job ids.

A **safe** verdict with a promoter is the one command that touches storage: it
promotes the ETag-pinned quarantine object through `ArtifactPromoter` *inside*
the same transaction boundary as the activation, then records the verdict and
activates via `ActivationPath.SAFE_VERDICT`. A promotion whose checksum or ETag
does not match the scan is refused before anything is copied, and a crash after
the copy but before the commit is recoverable because the promoter treats an
already-verified published object as idempotent.

The same transaction **publishes the version** when this activation is what
completes it: `Version.publish` requires every artifact to be downloadable, so
the last artifact's safe verdict is the moment the version becomes
`PUBLISHED` and therefore downloadable. Publication is never partial — a
version with artifacts still scanning stays `DRAFT` — and it is a consequence
of the verdict, not its precondition: if the aggregate refuses (archived
software, a revoked version), the artifact stays activated and the version
stays unpublished. The version row is persisted with the same
compare-and-set discipline as the artifact row (`save_version_transition`),
and the `VersionPublishedEvent` the aggregate records is dispatched with the
transition's events rather than left pending.

No API route calls this service; the scan workers do, through the composition
described in §8.3.

---

## 7. Port definitions

Eight ports, all in `domain/ports/`. The single-root `Storage` protocol and the
`ArtifactStager`/`MalwareScanner` ports they once had company here were removed
with generation 1; the storage surface is now split by what an operation may do
to an object, which is the boundary the scanner design actually turns on.

| Port | Contract |
|---|---|
| `QuarantineStore` | `save(*, storage_key, source_path: Path, sha256: str) -> StoredObject`, `save_stream(*, storage_key, source, max_size_bytes) -> StoredObject`, `stat(*, storage_key)`, `exists(*, storage_key)`, `delete(*, storage_key)`, `open_stream(*, storage_key, expected_etag=None)`. Every upload lands here; only the marketplace writes and the scanner reads. **All synchronous** by design; callers use `asyncio.to_thread`. |
| `PublishedStore` | `exists(*, storage_key)`, `delete(*, storage_key)`, `open(*, storage_key) -> BinaryIO`, `presign_download(*, storage_key, filename) -> SignedDownloadUrl`. Downloads are served from here and from nowhere else; an object reaches this area only through `ArtifactPromoter`. |
| `ArtifactPromoter` | `promote(*, storage_key, expected_sha256, expected_etag)`. The only operation that moves an object to publication, and the only caller is the verified Safe-verdict workflow (§6.5). |
| `DownloadSigner` | `create_url(*, storage_key, method="GET") -> SignedDownloadUrl`, `verify_token(*, storage_key, expires, token, method="GET") -> TokenVerification`. The expiry comes from adapter settings, not the caller. `TokenVerification` carries a `valid` flag plus a `TokenRejectionReason` (missing / malformed / invalid_resource / unsupported_method / expired / signature_mismatch); a bare `bool` previously collapsed all six into one answer. The signature is checked *before* the expiry, so `expired` means the signature is authentic and has lapsed — otherwise anyone could present an unsigned token with a past expiry and be told the one answer that means "ask again". `SIGNED_DOWNLOAD_METHODS` is `{GET}` and a test asserts it against the router's declared methods, because FastAPI's `APIRoute` does not derive `HEAD` from `GET` and admitting it would mint URLs that answer 405. |
| `ScanJobQueue` | `enqueue(*, artifact_id, version_id, software_id, object_key, expected_sha256, expected_size, expected_etag, declared_filename)`. The capability this context asks of the scanning context: queue the stored object for a verdict. Primitive-shaped on purpose — it names no scanning type, and the scanning side's `ScanJobIntake` satisfies it structurally, so neither context imports the other's domain (R2). |
| `NotificationSender` | `send(*, recipient_id, event: SoftwareDomainEvent, channels: list[str])`. Declared and unused — no implementation exists. |
| `DomainEventPublisher` | `publish(events: Sequence[DomainEvent])`. The real outbound port for events; the previous document named `NotificationSender` for this role. |
| `SoftwareManagementUnitOfWork` | §10.1. |

The incoming upload crosses the boundary as `ArtifactStreamUpload`
(`domain/ports/artifact_upload.py`): an opaque request stream plus a filename
and content type. It deliberately names no staging file — bounded reads,
hashing, size enforcement and partial-write cleanup all belong to
`QuarantineStore.save_stream`.

The storage ports carry their own six-class exception hierarchy
(`StorageError`, `StorageUnavailableError`, `StorageWriteError`,
`StorageReadError`, `StorageFileNotFoundError`, `StorageSecurityError`) in
`domain/ports/storage.py`. ADR 0003 consolidated these with an identical set
that the generation-1 filesystem adapter had been defining separately, because
the split meant callers catching the *infrastructure* class never caught the
*domain* one and a missing file surfaced as a 500 from an unrelated frame. The
S3 adapter raises the domain classes by identity, and
`tests/unit/test_storage_port.py` pins that.

`SignedDownloadUrl` is defined in `domain/ports/download_signer.py`, not in
`domain/value_objects/`, because it is the result of a port call rather than a
concept the domain reasons about. The previous document listed it as a value
object.

**Rule:** application services depend only on these protocols. `Depends()` wires
the concrete implementations, at the context root rather than at the API edge.

---

## 8. Infrastructure adapter responsibilities

### 8.1 Persistence

| Component | Role |
|---|---|
| `SQLAlchemySoftwareRepository` | Implements `ISoftwareRepository` over an async session. |
| `CategoryRepository` | Implements `ICategoryRepository`. Its name is the one place in this context where the implementation and the port differ by more than an `I` and a `SQLAlchemy` prefix. |
| `software_mapper.py` | Module functions, §5.3. There is no `SoftwareMapper` class, and there never was. |

*(not implemented)* `CategoryMapper` and `ArtifactMapper` as classes; the
functionality exists, the classes do not.

### 8.2 Storage

| Component | Role |
|---|---|
| `S3Storage` | The only backend. Synchronous boto3 over any S3-compatible endpoint (RustFS in development, managed S3 in production); callers run it with `asyncio.to_thread`. Two buckets — quarantine and published — with multipart transfers, SHA-256 stored as object metadata, ETag-pinned conditional reads, post-write size verification, and boto errors translated into the domain's storage exceptions so no endpoint or key ever reaches an error message. |
| `S3QuarantineStore` / `S3PublishedStore` / `S3ArtifactPromoter` | The three split-port views over one adapter. The promoter verifies the quarantine object against the scan's expected checksum and ETag before copying, verifies the copy, and only then drops the original; re-running it after a crash lands on an already-verified published object and returns. |
| `HmacDownloadUrlSigner` | HMAC-SHA256 signed URL generation and verification, in `app/infrastructure/storage/hmac_download_signer.py`. Signs the API's serving route, not the storage backend, so it is independent of where the bytes live. |

There is deliberately no backend switch: the generation-1 filesystem adapter and
its `PACKAGE_STORAGE_BACKEND` selector were removed, and
`app/modules/shared/container.py` builds the one adapter plus its three views as
module-level singletons. Development gets RustFS from `docker-compose.yml`, with
`S3_AUTO_CREATE_BUCKETS` letting the API create the two buckets at start-up;
production buckets come from IaC and the flag stays off (`ensure_buckets`
refuses when it is off).

Two mechanisms in `save_stream` are load-bearing and were only correct once
tested (`tests/integration/test_s3_storage_adapter.py`, moto-backed):

* **Reads honour requested sizes faithfully.** The transfer manager decides
  single-PUT versus multipart by comparing a probe read against the threshold;
  a capped read reports every stream as smaller than it is and silently
  truncates uploads above the cap. A read with no size is a read-to-end.
* **The checksum is stamped after the upload.** The SHA-256 is only known once
  the stream has been consumed, and promotion verifies the quarantined object
  against it by reading it back from metadata — so the adapter stamps it with a
  metadata-replace copy and heads once more for the final size and ETag.
  Entity tags are quoted at the wire boundary (`If-Match`,
  `CopySourceIfMatch`); the bare form is refused with a 412 by strict servers.

*(not implemented)* `AzureBlobStorage` and any other backend; presigned
direct-from-store downloads — `presign_download` is implemented on the adapter
and declared on `PublishedStore`, but no flow calls it: downloads stream through
the API's signed-URL serving route instead. Wiring presigning would change URL
semantics and needs a public-endpoint configuration decision first.

Migrating to another S3-compatible store requires no change to Domain or
Application. That claim holds: the services depend on the three split ports and
never import the adapter.

### 8.3 Scanning

Scanning is asynchronous and fail-closed. Uploads queue a durable `ScanJob`
(§6.1); the relay workers in `app/modules/scanning/infrastructure/workers.py`
admit the job with
the scanner before reading a byte, stream the quarantine object through
`relay_quarantine` re-hashing every chunk, and hand the verified report to
`ArtifactLifecycleService.apply_verdict` (§6.5). The local heuristic malware
scanner that generation 1 ran inline was removed with it: there is no
synchronous scan fallback, and an artifact whose verdict never arrives stays
`SCAN_PENDING` — undownloadable by construction.

| Component | Role |
|---|---|
| `HttpScannerClient` | mTLS scanner adapter with streaming content upload, in the scanning module's `infrastructure/`. Implements the `ScannerClient` and `ScannerRelayClient` ports. `fetch_report` follows the OpenAPI contract: the scanner API carries no report endpoint, so the status response names the report object and its digest, the bytes are read from the private reports store, and they are verified — digest, canonical form, Ed25519 signature, schema, job/submission identity, binary hash and size, verdict against the status — before a verdict is returned. |
| `FakeScannerClient` | Deterministic double for lifecycle and crash-recovery tests; scripted reports, admission capacity, rejection. Scripted reports are pre-bound by the test that scripts them. |
| `S3ReportObjectReader` | Read-only access to the scanner's reports bucket (`app/infrastructure/storage/s3_report_reader.py`). The reports bucket belongs to the scanner environment: the scanner writes, the marketplace reads with a read-only identity and never signs, writes, or touches the artifact buckets. References are charset-checked before they become keys; objects are bounded before they are buffered. |

**The worker composition is built**
(`app/modules/scanning/infrastructure/scan_context.py`): the arq
settings classes supply `on_startup`/`on_shutdown` hooks that construct the
repository on a worker-owned session, the orchestrator, the quarantine store
view, the promoter, the lifecycle service and the scanner client, and the
control pool runs `reconcile_scan_jobs` on a cron — the producer that turns
committed `ScanJob` rows into Redis wake-ups. PostgreSQL stays the source of
truth for every claim and lease; Redis carries wake-ups only, and a lost Redis
changes latency, never correctness.

Enablement is fail-closed and decided by settings: `SCANNER_INTEGRATION_MODE=off`
(without `SCANNER_ALLOW_FAKE`) starts the workers inert — jobs accumulate in
PostgreSQL, artifacts stay `SCAN_PENDING`, and the security views show them as
queued. `SCANNER_ALLOW_FAKE` is the explicit development opt-in that runs the
pipeline against the deterministic fake scanner; production rejects it outright.
Any active mode requires the mTLS endpoint and certificate files the settings
validator enforces — and, in every environment, `SCANNER_REPORT_PUBLIC_KEY`:
the path to the Ed25519 PEM public key reports are signed with, loaded at
startup, refused if missing or of the wrong type. A worker that cannot verify
reports does not start; a report that cannot be verified is not a verdict.

Two invariants the composition keeps:

* **One job at a time per worker process** (`max_jobs = 1` on both pools). The
  session, repository and unit of work are shared for the process lifetime,
  which is safe only while jobs are serial; throughput comes from replicas.
* **The transfer lease is released inside the fenced save that commits the
  `SCANNING` transition** — the lease protected the transfer, and holding it
  would park a scanned job until expiry, where the control claim (which
  refuses another owner's live lease) could not pick it up.

Verdicts are applied *before* the job is marked complete, so a crash between
the two re-polls and re-applies idempotently instead of stranding the
artifact; the lifecycle service no-ops an already-applied verdict for the same
job.

Report trust is layered. The HTTP adapter verifies the signed report itself
(`app/modules/security/scanner_report_verifier.py`: digest against the status,
canonical JSON, Ed25519 signature, strict schema, job/submission identity,
binary binding, verdict against the status) before returning a report at all.
The orchestrator then runs the baseline `StrictReportVerifier` — a second,
independent check of the report against the job it is about to apply it to —
which is also the only verification the fake-scanner path has. A failure at
either layer raises, and the orchestrator's existing boundary fails the job:
an untrustworthy report can never become a verdict.

*(not implemented)* `ClamAVScanner`, `VirusTotalScanner`, a `HeuristicScanner` by
that name, and report-key rotation — v1 trusts one static public key per
environment (ADR 0044); KMS-backed versioned keys are the production evolution
of ADR 0033, not a v1 dependency.

### 8.4 Event delivery

| Component | Role |
|---|---|
| `LoggingDomainEventPublisher` | Logs `event_type`, `aggregate_id`, `event_id`. Never raises. |

*(not implemented)* Every notification adapter. `NotificationSender` is a port
with no implementation and no caller.

---

## 9. Dependency injection

### 9.1 Composition roots

There are two, by design (ADR 0011):

- `app/modules/software_management/dependencies.py` — this context's providers
- `app/modules/shared/dependencies.py` — `get_db`, `get_redis`, `get_unit_of_work`,
  the three with no owning context

```python
def get_quarantine_store() -> QuarantineStore:
    return quarantine_store                           # singleton from shared/container.py

def get_published_store() -> PublishedStore:
    return published_store                            # same adapter, other area

def get_artifact_promoter() -> ArtifactPromoter:
    return artifact_promoter                          # same adapter, promotion path

def get_signer() -> DownloadSigner:
    return signer                                     # same

event_publisher = LoggingDomainEventPublisher()

def get_event_publisher() -> DomainEventPublisher:
    return event_publisher

def get_category_service(unit_of_work: UnitOfWork = Depends(get_unit_of_work)) -> CategoryService: ...

def get_download_service(signer, unit_of_work, published) -> DownloadService: ...

def get_software_service(
        download_service, quarantine, unit_of_work,
        category_service, event_publisher) -> SoftwareService: ...
```

The storage singletons are built once in `app/modules/shared/container.py` —
one `S3Storage` adapter and its three split-port views — because the scanning
workers need the same adapter under a different identity, and two adapters would
mean two connection pools and two signing clients behind one bucket pair.

Note what the previous version of this document got wrong here, since it is the
part most likely to be copied: it showed four `async` providers that switch on a
`settings.backend` string and raise `ConfigurationError` on anything unsupported.
None of those switches exists, and after the generation-1 removal there is no
backend to switch between. The providers are two-line returns of module-level
singletons; `get_software_service` takes five dependencies and no `signer` at
all — the signer reaches `SoftwareService` indirectly, through
`DownloadService`. The upload size bound
(`settings.PACKAGE_UPLOAD_MAX_SIZE_BYTES`) is read here, at the composition
root, and passed to `SoftwareService` as a value, which is what keeps `app.core`
out of the application layer (R8).

### 9.2 Rules

- Services receive dependencies by constructor injection.
- Routers obtain services through `Depends()`.
- No service locator.
- Configuration flows environment → settings → factories → services.

The concrete `UnitOfWork` is named in the providers' type hints, which is
infrastructure in a `dependencies.py` and therefore not subject to R4.

---

## 10. Transactions

### 10.1 The unit of work

`domain/ports/unit_of_work.py` declares a per-context `Protocol`:

```python
class SoftwareManagementUnitOfWork(UnitOfWorkPort, Protocol):
    @property
    def software_repo(self) -> ISoftwareRepository: ...
    @property
    def category_repo(self) -> ICategoryRepository: ...
```

Five contexts each declare their own, listing only their own repositories. One
concrete `UnitOfWork` at `app/infrastructure/database/unit_of_work.py` satisfies
all five and asserts conformance to each at import time, because a `Protocol` is
structural and a missing repository is otherwise an `AttributeError` on the first
request that needs it.

That concrete class also exposes `user_repo`, `session_repo`, `chat_message_repo`,
`resource_repo` and `audit_repo`, plus `commit()`, `rollback()` and `read_only()`.
`__enter__` and `__exit__` raise `TypeError` on purpose, to catch a synchronous
`with` on an async unit of work.

**There is no `artifact_repo`**, deliberately: an artifact has no independent
lifecycle and is reached through its version.

### 10.2 Usage

```python
async with self._uow:
    software = await self._uow.software_repo.get(software_id)
    software.update_pricing(price_cents=cents, currency=currency)
    await self._uow.software_repo.save(software)
    # commit on clean exit
```

Repositories `flush()` and `refresh()` but never commit; the unit of work does.

### 10.3 Read-only transactions

```python
async with self._uow.read_only():
    software = await self._uow.software_repo.get(software_id)
```

Used in twenty-two places, fourteen of them in this context. `read_only()` also
rolls back on exception, so a read cannot leave a transaction open.

### 10.4 Error semantics

- An exception inside `async with` triggers rollback.
- Driver errors are translated **in the repository**, not in the application
  service: `sqlalchemy_software_repository.py` raises the domain's
  `RepositoryUnavailableError` and `category_repo.py` raises
  `CategoryRepositoryUnavailableError` (503 each). The previous version of this
  document put this in the application layer, which R8 has forbidden since
  Phase 3, and named a `SoftwareRepositoryUnavailableError` that exists only as
  an import alias in `app/exceptions/handlers.py:36`.
- Domain exceptions propagate unchanged to the handlers in §12.
- **One service does it the other way.** `SearchService.search` wraps the
  repository call in `except Exception` and re-raises `RepositoryUnavailableError`,
  so it both translates a driver error the repository already translated and
  swallows every other one — a `SoftwareNotFoundError` from the repository would
  reach the client as "Search repository unavailable". It is the only place in the
  context where a service names a repository-unavailability error, and
  `DownloadService.record_download` carries a comment explaining why it does not
  do the same. Recorded in `docs/REVIEW.md`, Phase 9a.

---

## 11. Events

### 11.1 The pattern

1. An aggregate method records a domain event on itself.
2. The application service calls `pull_events()` **after** the transaction
   commits, and passes the events to `DomainEventPublisher`.
3. An adapter delivers them.

Never before the commit: a rollback would take the facts back, and dispatching
first is how a queue ends up holding events for a transaction that never
happened.

### 11.2 What is recorded, and what is delivered

`domain/events/events.py` defines 20 classes: a `SoftwareDomainEvent` base and 19
concrete events. The previous version of this document tabulated four, two of
which (`SoftwareCreated`, `ArtifactUploaded`) have never existed, and it attributed
`ArtifactAddedToVersion` to `Version.attach_artifact`, a method that records
nothing.

| Signal | Recorded by | Dispatched? |
|---|---|---|
| `VersionAddedEvent` | `Software.add_version` | upload path only |
| `ArtifactAddedToVersion` | `Software.add_artifact_to_version` | upload path only |
| `SoftwarePriceUpdatedEvent` | `Software.update_pricing` | **no** |
| `VersionDeprecatedEvent` | `Software.deprecate_version` | **no** |
| `VersionRevokedEvent` | `Software.revoke_version` | **no** |
| `SoftwareDownloadedEvent` | `Software.increment_download_count` | **no** — and `record_download` is the only thing that emits it in practice |
| `SoftwarePublishedEvent` | `Software.publish` | **no** (no service calls it) |
| `SoftwareVisibilityUpdatedEvent` | `Software.change_visibility` | **no** (no service calls it) |
| `SoftwareAccessPolicyUpdatedEvent` | `Software.change_access_policy` | **no** (no service calls it) |
| `SoftwareArchivedEvent` / `SoftwareRestoredEvent` / `SoftwareDeletedEvent` | `archive` / `restore` / `mark_deleted` | **no** (no service calls it) |
| `VersionPublishedEvent` | `Software.publish_version` | **no** (no service calls it) |
| `VersionRemovedEvent` | `Software.remove_version` | **no** (no service calls it) |
| `SoftwareRenamedEvent`, `SoftwareDescriptionUpdatedEvent`, `ArtifactRemovedFromVersion` | **nothing** | defined and never recorded |

Two distinct defects are visible in that table. The first is that four reachable
write paths record events that no publisher ever sees, so
`SoftwareDownloadedEvent` — the event analytics would most want — is never
delivered. The second is that six event classes exist with no producer, two of
them for methods that deliberately record nothing.

Eight of the fourteen recorded signals come from aggregate methods no service
calls, which is the mirror of the same problem: the aggregate offers a lifecycle
the application layer never drives.

The former `MalwareScan*` events are gone: scanning became asynchronous and
fail-closed (§8.3), so a scan result arrives as a verified report applied through
`ArtifactLifecycleService`, which publishes `ArtifactStatusChangedEvent` — a real
signal with a producer — rather than as an inbound event fed into the entity.

### 11.3 Delivery semantics

- Aggregates record; services dispatch; adapters deliver. The `event_publisher.py`
  docstring cites this section by number.
- **Delivery is at-most-once, not at-least-once.** `pull_events()` clears the list
  before the publisher is called, so a publisher that raises loses the events. The
  only adapter logs and cannot fail, so nothing is lost today — but the previous
  version of this document's claim of "idempotent where possible (at-least-once
  delivery)" describes an outbox, and there is no outbox.

---

## 12. Errors

### 12.1 Domain exceptions

`domain/exceptions.py` holds 30 classes, not the 5 the previous version listed. The
shape is not two independent hierarchies: `SoftwareDomainError` is the root, with
20 direct subclasses, and `CategoryDomainError` is one of them — a category failure
is caught by `except SoftwareDomainError`, which is why every `software_router`
handler also answers for categories. Below `CategoryDomainError` there are five
more. All 28 are catchable as `SoftwareDomainError`.

The base classes are `SoftwareDomainError`, `SoftwareNotFoundError`,
`SoftwareAccessDeniedError`, `InvalidStateTransitionError` and
`RepositoryUnavailableError` — all present, all with the documented names. Also
`VersionNotFoundError` and `ArtifactNotFoundError`, which extend
`SoftwareNotFoundError` rather than the root, so a 404 handler for the parent
covers both; `VersionNotDownloadableError`, `DownloadDeniedError`,
`SoftwareArchivedError`, `SoftwareDeletedError`, `SoftwareNotPublishedError`,
`VersionUnavailableError`, `OwnerCannotPurchaseError`, `DuplicatePurchaseError`,
`InvalidSemVerError`, `ArtifactIntegrityError`, `MalwareScanPendingError`,
`SoftwareValidationError` (a frozen dataclass, not a plain `Exception`), the three
download-delivery classes below, and the six `Category*` classes.

Three download-delivery errors sit under `SoftwareAccessDeniedError` rather than
the root, because all three refuse a request that carries no credentials of its
own: `InvalidDownloadTokenError` (missing, malformed, forged, or bound to another
resource or method), `ExpiredDownloadTokenError` (authentic but lapsed), and
`UnsafeStorageKeyError` (the token was authentic, but the key it is bound to is
not addressable by the store). The first two are separate classes because their
remedies differ: a lapsed link is fixed by asking for a new one, a forged one is
not, and collapsing them into one 403 told a client with a stale link that it had
been refused access.

The third is a sibling rather than a fourth reason to merge, and the distinction
is narrow enough to be worth stating. It was previously raised *as*
`InvalidDownloadTokenError`, which made an unaddressable key indistinguishable
from a forged token even in the logs — and the two call for opposite responses,
since one means a client with a broken link and the other a request probing the
storage layout. It is reachable only when the signer accepts a key that the
adapter then refuses: the signer validates the key's *syntax*, the adapter
enforces its own stricter key policy and, on the filesystem generation that this
replaced, resolved paths that no string-level check can see (a symlink leaving
the root). On object storage the residual case is the adapter's key policy and
whatever makes a well-formed key unreachable.
`ArtifactStorageUnreadableError` is *not* a denial: it is a server-side failure
(500) whose message is deliberately generic, because the adapter's own message
can name the store's internal layout.

Three names in `app/exceptions/exceptions.py` collide with domain names
(`RepositoryUnavailableError`, `DuplicatePurchaseError`,
`OwnerCannotPurchaseError`), and `handlers.py` aliases around the collision:
line 36 imports the domain `RepositoryUnavailableError` *as*
`SoftwareRepositoryUnavailableError` while line 17 imports the shared-kernel class
of the same name unaliased. Both are registered for 503, so the collision is
currently harmless, and worth knowing before adding an import.

### 12.2 Application layer

- Never raises `HTTPException` or any framework error; R8 enforces it.
- Does not catch driver errors; the repository owns that (§10.4).

### 12.3 Two translation layers, and they disagree

This is the most consequential thing the previous version of this document got
wrong, because it described one layer and there are two.

**Layer 1 — the global registry, `app/exceptions/handlers.py`.** Every handler
returns a `JSONResponse`, not `raise HTTPException`; the previous version showed a
handler that re-raises. It registers 57 typed exception handlers across the whole
app, not just this context, plus a catch-all `Exception` handler, and maps them
to ten status codes — seven of them beyond the 400/403/404 this context produces
on its own (401, 409, 410, 422, 429, 500, 503).

| Exception | Status |
|---|---|
| `SoftwareDomainError` (and `CategoryDomainError`, `ResourceDomainError`, `DomainError`) | 400 |
| `SoftwareAccessDeniedError`, `SoftwareOwnerCannotPurchaseError`, `SoftwareNotPublishedError`, `DownloadDeniedError`, `InvalidDownloadTokenError`, `UnsafeStorageKeyError` | 403 |
| `SoftwareNotFoundError`, `VersionNotFoundError` via base, `CategoryNotFoundError`, `StorageFileNotFoundError` | 404 |
| `InvalidStateTransitionError`, `SoftwareArchivedError`, `VersionUnavailableError`, `MalwareScanPendingError`, `DuplicateCategoryError`, `CategoryInUseError`, `CategoryDeletedError`, `SoftwareDuplicatePurchaseError`, `ConflictError` | 409 |
| `SoftwareDeletedError`, `ExpiredDownloadTokenError` | 410 |
| `InvalidSemVerError`, `ArtifactIntegrityError`, `SoftwareValidationError`, `ValidationError`, `InvalidMoneyError`, `InvalidCurrencyError` | 422 |
| `RepositoryUnavailableError` (both the domain class and the shared-kernel one), `SoftwareRepositoryUnavailableError` (an alias of the domain class), `CategoryRepositoryUnavailableError`, `StorageUnavailableError`, `ExternalServiceError` | 503 |
| `StorageError`, `StorageReadError`, `StorageWriteError`, `ArtifactStorageUnreadableError` | 500 |
| `UnauthorizedError` | 401 |
| `PermissionError` | 403 |
| `TooManyRequestsError` | 429 |

**Layer 2 — the context's own, `api/errors.py`.** `http_error(exc)` maps
`SoftwareAccessDeniedError`→403, `SoftwareNotFoundError`→404, and **everything
else**→400. Every `software_router` handler wraps its body in
`except SoftwareDomainError: raise http_error(exc)`.

**They conflict, and the conflict is observable.** `InvalidStateTransitionError`
is a `SoftwareDomainError` subclass, so when it is raised inside a route — as it
is, by `update_pricing` on archived software — the router catches it and returns
**400**, not the 409 the registry declares. The 409 handler is reachable only for
errors raised outside a route handler's `try`. The same shadowing applies to
`SoftwareArchivedError` (409→400), `MalwareScanPendingError` (409→400),
`DownloadDeniedError` (403, which happens to agree) and `RepositoryUnavailableError`
(503→400).

The search route adds a third translation to the two: `software_router.py:339`
catches bare `Exception` and answers 503, so a search failure reports itself as
unavailable whatever actually went wrong. That status happens to be right for the
one failure the route can produce — the repository's 503, re-wrapped by
`SearchService` (§10.4) — and wrong for every other.

`api/errors.py` is the older of the two and the registry is the more complete, so
the likely intent is the reverse of the current behaviour. Correcting it changes
status codes, so it is not done inside a phase whose invariant is that the HTTP API
does not change. Recorded in `docs/REVIEW.md`, Phase 9a.

### 12.4 Driver and storage error translation

| Adapter raises | Translated to | By | Status |
|---|---|---|---|
| `SQLAlchemyError` | `RepositoryUnavailableError` | `sqlalchemy_software_repository` | 503 |
| `SQLAlchemyError` | `CategoryRepositoryUnavailableError` | `category_repo` | 503 |
| `StorageFileNotFoundError` | `ArtifactNotFoundError` | `DownloadService.read_file` | 404 |
| `StorageSecurityError` | `UnsafeStorageKeyError` | `DownloadService.read_file` | 403 |
| `StorageUnavailableError` | `ExternalServiceError` | `DownloadService.read_file` | 503 |
| `StorageReadError` | `ArtifactStorageUnreadableError` | `DownloadService.read_file` | 500 |
| any `StorageError` on the upload path | `SoftwareDomainError("Uploaded artifact could not be stored.")` | `SoftwareService._process_artifact` | 400 via `http_error` |

There is no `MalwareScanError` and no `MalwareScanPendingError` translation on the
upload path: scanning is asynchronous (§8.3), so the upload path never sees a
scan result. `MalwareScanPendingError` is raised by `Version.publish` instead,
when a version with a quarantined artifact is published. An oversized or
unstoreable upload surfaces as the `SoftwareDomainError` above, because the
storage adapter's `StorageWriteError` is caught and re-raised as a domain error
before the router maps it.

---

## 13. Logging

### 13.1 Principles

- Lazy `%s` formatting, never f-strings.
- Context ids in the line: `software_id`, `version_id`, `user_id`.
- No secrets: no tokens, no signed URLs, no storage paths, no API keys, no file
  contents.

### 13.2 By layer

| Layer | Logs |
|---|---|
| **Domain** | **Nothing.** No `domain/` file imports `logging`. |
| **Application** | Use-case start and end, authorization decisions, event dispatch. In practice only `CategoryService` (7 calls) and `DownloadService` (3) do this; `SoftwareService` has exactly two, both on failure paths — a cleanup that raised and a dispatch that raised. |
| **Infrastructure** | Integration attempts, retries, failures. |
| **API** | Request metadata — except `category_router.py`, which logs eight lifecycle lines (create, rename, update, delete, restore, each requested and completed). It is the most detailed logger in the context and it is in the transport layer. |

### 13.3 Known violations of this document's own rules

Stated because a standards section that the code breaks without comment is how
the rest of this document came to be wrong.

- `sqlalchemy_software_repository.py:69` uses an f-string in a `logger.error`
  call, which §13.1 forbids. It is the only such line in the context, and
  `category_repo.py` gets the same ten statements right.
- `software_service.py` logs the storage key on the cleanup-failure path
  ("Failed to cleanup artifact %s"). §13.1 gives "no storage paths" as an
  example of what not to log; a storage key is a logical identifier rather than
  a path, so it is on the right side of that line — but nobody decided that,
  and a key is one log call away from becoming a path. The S3 adapter logs
  operation names and error codes, never keys.
- `ruff` would catch the f-string and the 23 unsorted-import findings. See §18.

---

## 14. Naming, and where the code disagrees with the convention

| Concept | Convention | In this context |
|---|---|---|
| **Ports** | Interface name, no suffix | `QuarantineStore`, `PublishedStore`, `ArtifactPromoter`, `DownloadSigner`, `NotificationSender` follow it. `DomainEventPublisher` and the three repository ports do not. |
| **Implementations** | Descriptive prefix | `S3Storage`, `S3QuarantineStore`, `S3PublishedStore`, `S3ArtifactPromoter`, `HmacDownloadUrlSigner`, `SystemClock`, `LoggingDomainEventPublisher` follow it. |
| **Repository ports** | `I`-prefix | `ISoftwareRepository`, `ICategoryRepository` follow it. `ArtifactRepository` does not. |
| **Repository implementations** | Technology prefix | `SQLAlchemySoftwareRepository` follows it. `CategoryRepository` does not. |
| **Services** | Noun + `Service` | All five, including `SearchService` and the `SearchAlgorithm` collaborator. |
| **Entities** | Noun, no suffix | `Software`, `Version`, `Artifact`, `Category`. `AggregateRoot` lives in the shared kernel. |
| **Value objects** | Noun, no suffix | `SemVer`, `Money`, `Currency`, `SoftwareCard`, `OwnedSoftwareCard` are in `domain/value_objects/`. `SignedDownloadUrl` is in `domain/ports/download_signer.py`. There is no `Checksum` type — `Artifact.sha256` is a bare `str`. |
| **Events** | Past tense + `Event` | 18 of the 20 concrete events. `ArtifactAddedToVersion` and `ArtifactRemovedFromVersion` have no suffix. |
| **Exceptions** | Noun + `Error` | All 25. |
| **Schemas** | Noun + request/response hint | `SoftwareCreate`, `SoftwareRead`, `SoftwareVersionRead`, `ArtifactResponse`, `CategoryCreate` and the rest. There is no `DownloadResponse`; the download routes return a `RedirectResponse`. |

Never suffix a domain entity with `Model`, `Schema`, `DTO` or `Entity`. Held
throughout `domain/`. The ORM models use the `Model` suffix, but they are shared
infrastructure and deliberately named after the table they map.

**`SoftwareAccessPolicy` exists once**, at
`domain/policies/software_access_policy.py`, with no caller and no test — the
duplicate copy under a context-root `policies/` package and the ignored test
that imported it were removed with the generation-1 cleanup, and the two copies
had by then drifted apart enough that "byte-identical" was no longer true. It
is kept as a recorded decision point, not as working code.

Adopting it is a behaviour change, not a cleanup: `ensure_can_download` requires
`status == PUBLISHED` where the live path uses `is_downloadable()` (which also
accepts `DEPRECATED`), and requires `is_public()` even for a buyer. It also takes
a parameter named `owns_software` that a caller would have to pass
`has_purchase` into, so a purchasing-but-not-owning user would be told "Only
active owners may download". Recorded in `docs/REVIEW.md`, Phase 3 and Phase 9a.

---

## 15. Extending this context

### 15.1 A new storage backend

1. Implement `QuarantineStore`, `PublishedStore` and `ArtifactPromoter` in
   `app/infrastructure/storage/` (one adapter exposing three views is the
   shape `S3Storage` sets).
2. Build it in `app/modules/shared/container.py`, which currently constructs the
   one `S3Storage` adapter and its three views as module-level singletons.
3. No change to Domain, Application, or routers — they depend on the three
   split ports, never on the adapter.

There is no backend-selection switch any more: generation 1's
`PACKAGE_STORAGE_BACKEND` was removed with the filesystem adapter, and an
environment chooses its store by pointing the S3-compatible settings at it.

### 15.2 A scanner client for the relay

1. Implement the `ScannerClient` / `ScannerRelayClient` ports from the scanning
   module's `domain/ports.py` — `HttpScannerClient` and `FakeScannerClient` are
   the two existing shapes.
2. Build it in the worker composition (§8.3): the arq settings classes need an
   `on_startup` that supplies the orchestrator, the quarantine view, the
   promoter and the scanner client, and something must enqueue the first relay
   job from committed `ScanJob` rows.
3. No change to Domain or Application: the upload path enqueues a durable job
   and the verdict arrives through `ArtifactLifecycleService.apply_verdict`.

### 15.3 Notifications

1. `NotificationSender` already exists as a port. Implement it in
   `app/infrastructure/`.
2. Inject into the service that should notify.
3. The aggregates already record the events; connect them via
   `DomainEventPublisher` rather than adding a second path.

Note that the previous version of this section said to inject the sender into
`SoftwareService`'s constructor, which it does not have and which §11.2 shows is
the wrong port for the job anyway.

### 15.4 Caching

`app/infrastructure/redis/client.py` exists and is wired as `get_redis`, and
nothing in this context uses it. A `CachePort` in `domain/ports/` with a Redis
adapter is the natural shape, and cache at the repository level if the
invalidation story is simpler there.

### 15.5 Search

Already implemented, and the previous version of this section described it as
future work: `ISoftwareRepository.search_candidates` fetches candidates, and
`SearchService` + `SearchAlgorithm` rank them across name, description, popularity
and recency. The candidate fetch is capped at 500 and the ranking is in Python, so
a large corpus is where this would need a real search index.

The five signals are returned by one method, `_score_contributions`, as a mapping
of name to contribution; the score is its sum and `matched_fields` is its keys.
That is the shape Phase 9a changed — the two were derived separately before, and
disagreed, which is what the two long-failing tests in
`tests/unit/test_search_algorithm.py` were about.

`matched_fields` — the list of which signals moved a result's score — is a
debugging and analytics surface and is **not** part of any HTTP response. The
search route returns `items`, `scores`, `total`, `limit` and `offset`. That is
also why the exact-match bonus's case-sensitivity is tolerable to leave in place
for now: the token part of the name signal lowercases both sides, so `?q=MyPackage`
still scores the name match; only the whole-word `name_exact` bonus is lost. The
field that would reveal that is not on the wire, which is why the defect is pinned
by a test rather than fixed: fixing it changes `score`, and `score` is returned by
the search route. See `docs/REVIEW.md`, Phase 9a.

### 15.6 Analytics

`SoftwareDownloadedEvent` is recorded on every download and dispatched by nobody
(§11.2). An analytics adapter behind `DomainEventPublisher` is the whole change
once the dispatch is wired to the download path.

---

## 16. What shipped

This section replaces a "migration path from the current state" that described a
layout — `software/software.py`, `category/application/category_service.py`,
`software_repo.py` — which no longer exists anywhere. Every target it listed has
been reached, except that the adapters for storage, signing and scanning stayed in
the shared `app/infrastructure/` tree, which is a better answer than the one it
proposed.

The record of what was done, and why, is `docs/REVIEW.md` (phases 0–10) and
`docs/adr/0001` onward. Summarised by phase:

| Phase | Scope |
|---|---|
| 0 | Baseline commit; dependency and artefact hygiene |
| 1 | Layer boundary enforcement (R1–R8, with a shrink-only ratchet); mapper/presenter split |
| 2 | Per-context `UnitOfWork` ports; storage port and exception consolidation |
| 3 | `software_management` brought into line with its own rules; `ArtifactStager`; real domain events |
| 4 | `security` domain model; alerts decided in the domain |
| 5 | `resource` domain model |
| 6a/6b | `user` domain model; `ChatMessage` entity; AI provider port; `User` aggregate |
| 7a/7b | `UserSession` aggregate; composition root split by ownership (ADR 0011); revalidation off the ORM |
| 8 | `admin_router` moved into `security`; `LogTail` port; the ratchet drained to empty |
| 9a | This document corrected against the code; two `search_algorithm` tests re-enabled; `has_purchase` made loud |
| 10 | Generation-1 storage removed: the single-root `Storage` protocol, the filesystem adapter, the upload stager and the local heuristic scanner are gone; the split quarantine/published/promoter ports over S3-compatible storage are the only generation (ADR 0041) |

The boundary rules, the empty ratchet, and the route-table guard are all
referenced from §3.1 and §18.

---

## 17. Why the design is what it is

### 17.1 Why a separate `DownloadService`?

Downloads are a distinct concern from management. Authorization differs (purchase
check versus owner check), metrics are naturally per-download, and URL signing has
its own lifecycle. The split keeps one authority for the download path rather than
three copies of the same two-line check — a duplication that this context still
has, in `SoftwareService.download_url`, `SoftwareService.download_artifact_url` and
`DownloadService.create_download_url`, which is the actual reason the extraction
has not finished.

### 17.2 Why ports in the domain layer?

Ports define what the domain needs, not how it is delivered. The domain stays
testable without infrastructure, adapters have a stable contract, several adapters
can coexist, and the domain never depends on framework details.

### 17.3 Why services orchestrate rather than entities?

Entities own invariants; services own workflows — opening a transaction, loading
aggregates, calling commands in the right order, dispatching events, translating
infrastructure failures. Keeping them apart is what makes the invariants testable
without a database.

### 17.4 Why are the aggregates not anemic?

`Software` exposes `publish()`, `archive()`, `increment_download_count()` and the
rest, so an invariant cannot be bypassed by assigning to a field.

The counter-example is in the same document: `Category` is a typed record with two
invariants enforced by its service, because both are properties of a set rather
than of one member of it. The right conclusion was not "make Category anemic" but
"Category is not an aggregate root, and should not pretend to be".

### 17.5 Why do mappers live in infrastructure?

They translate between the persistence model and the domain model, so they depend
on both. ADR 0002 moved them out of the shared kernel, which had made anything
importing a shared helper silently acquire a dependency on this context's
entities. `category_repo.py` inlining its two mapper functions is the remaining
inconsistency with this principle.

### 17.6 Why is CQRS optional?

`application/commands/`, `queries/` and `dto/` do not exist, and are not
planned. Read-heavy endpoints can gain read-model projections without changing the
write model, but nothing in this context needs it, and an empty package tree is
worse than no package tree.

### 17.7 Why does dispatch happen in the application service?

Aggregates record; only the application service knows when the transaction has
committed. Dispatching from the aggregate would publish facts that a later
rollback could retract.

---

## 18. Quality gates

What is enforced, and what is not. The previous version of this section listed
five gates and three of them were not enforced by anything.

| Gate | Enforced? | By |
|---|---|---|
| Domain imports no framework, ORM, driver or pydantic | **yes** | R1, R3 — AST, in CI |
| No cross-context `domain/` import except via a port reader | **yes** | R2 — AST, in CI |
| Application imports no `api`/`schema`/`infrastructure` | **yes** | R4 — AST, in CI |
| No ORM model in an application service | **yes** | R5 — AST, in CI |
| No SQLAlchemy statement in a router | **yes** | R6 — AST, in CI |
| No cross-context `api/` import | **yes** | R7 — AST, in CI |
| No framework, ORM or filesystem in a service | **yes** | R8 — AST, in CI |
| Request path imports no ORM model | **yes** | `test_request_path_has_no_orm_models.py` |
| No port member silently defaulted by inheritance | **yes** | `test_ports_have_no_silent_defaults.py` (Phase 9a) |
| Route table unchanged | **yes** | `test_public_http_surface.py` |
| This document matches the code | **yes** | `test_architecture_doc_matches_code.py` (Phase 9a) |
| **`mypy --strict`** | **no** | mypy is not installed, has no config file, is not in `requirements.txt`, and no CI job runs it. `test_ports_have_no_silent_defaults.py` and this document's guard use `# type: ignore` where a real type checker would object. |
| **`ruff` clean** | **no** | ruff is not in `requirements.txt` and there is no `pyproject.toml`, `ruff.toml` or `setup.cfg` — it was found on a developer's machine, not configured for anyone. A bare `ruff check app/modules/software_management` reports 111 findings: 65 `B008` (`Depends()` in a default argument — the FastAPI idiom), 23 `I001` (unsorted imports), 5 `UP035`, 3 `BLE001`, 3 `RUF022`, 3 `UP006`, 2 each of `TRY401`, `UP037` and `UP045`, and one each of `F541`, `PIE790` and `PYI013`. The three `BLE001` are the blind excepts in §12.3 and §15.5's search path. |
| **Async I/O everywhere** | **no, and not the design** | Repositories are async. `S3Storage` and the signing adapter are synchronous by design, with `asyncio.to_thread` at the call sites, because blocking I/O in a coroutine stalls every other in-flight request on the worker — the same defect Phase 6a found in the support-chat adapter. The scan relay streams the object in bounded chunks rather than materialising it, on either backend. |
| **Test coverage of domain invariants** | **partly** | The historical Phase 9a gaps included `Category` invariants and Artifact hash verification. Artifact lifecycle/hash tests now exist in `tests/unit/test_artifact_entity.py`; repository-backed lifecycle coverage remains a separate task. |

CI runs three jobs: `pytest`, the layer rules, and `alembic check` for
un-migrated models. It does not run a type checker or a linter, because neither is
configured.

---

## 19. Summary

- **Stability**: domain logic changes rarely; adapters change often.
- **Testability**: the domain is testable with no framework, and is tested that
  way.
- **Extensibility**: a new storage backend or scanner client is an adapter and a
  composition-root branch. `SoftwareService` no longer knows about scanners at
  all: uploads enqueue a durable job, and verdicts arrive through
  `ArtifactLifecycleService`.
- **Honesty**: the parts of this design that are not finished — the two
  translation layers that disagree, the events nobody dispatches, the policy nobody
  calls, the routers that build their own unit of work, the gates that are not
  enforced — are named above rather than described as if they were working.

`authentication`, `security`, `resource` and `user` follow this structure.
`analytics` and `designs` do not yet, and `docs/REVIEW.md` records where each
diverges and why.
