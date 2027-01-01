"""Guards the generation-2 storage port consolidation.

The codebase used to carry two storage generations at once: a single-root
``Storage`` protocol backed by ``LocalStorage``, and the split
``QuarantineStore`` / ``PublishedStore`` / ``ArtifactPromoter`` ports backed by
``S3Storage``. The first generation was removed; these tests pin the shape that
removal left behind, so it cannot quietly grow back:

1. the adapter raises the domain's exception classes by identity -- a service
   catching the domain class must catch what the adapter actually raises;
2. every adapter implements its port completely -- a port member left to the
   protocol's ``...`` body returns ``None`` silently (the defect
   ``test_ports_have_no_silent_defaults.py`` exists for);
3. each port lists only the members its context needs;
4. the HTTP handlers are keyed to the same exception classes the adapters
   raise;
5. the removed generation stays removed.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from app.exceptions import handlers
from app.infrastructure.storage import s3_storage
from app.infrastructure.storage.hmac_download_signer import HmacDownloadUrlSigner
from app.infrastructure.storage.s3_storage import (
    S3ArtifactPromoter,
    S3PublishedStore,
    S3QuarantineStore,
    S3Storage,
)
from app.modules.software_management.domain.ports import download_signer as domain_signer
from app.modules.software_management.domain.ports import storage as domain_storage


def _protocol_member_names(port: type) -> set[str]:
    """Return the members a protocol declares.

    Python 3.12+ caches them on ``__protocol_attrs__``. Python 3.11 does not
    expose that attribute, so fall back to collecting the names declared in
    the protocol's class namespaces and annotations, skipping the typing
    machinery itself (the same set ``typing._get_protocol_attrs`` computes).
    """
    cached = getattr(port, "__protocol_attrs__", None)
    if cached is not None:
        return set(cached)
    members: set[str] = set()
    for base in port.__mro__[:-1]:
        if base.__name__ in ("Protocol", "Generic"):
            continue
        annotations = getattr(base, "__annotations__", {})
        for name in (*base.__dict__, *annotations):
            if (
                name.startswith("__")
                or name.startswith("_abc_")
                or name in {"_is_protocol", "_is_runtime_protocol"}
            ):
                continue
            members.add(name)
    return members


@pytest.mark.parametrize(
    "name",
    [
        "StorageError",
        "StorageUnavailableError",
        "StorageWriteError",
        "StorageFileNotFoundError",
    ],
)
def test_adapter_raises_the_domain_exception_classes(name: str) -> None:
    # StorageReadError and StorageSecurityError are deliberately absent: the
    # S3 adapter never raises them (a failed get_object surfaces as
    # not-found, unavailable, or write per its error translation, and an
    # unaddressable key is refused by the signer before storage is consulted),
    # so there is no identity to pin. The handler mapping below still covers
    # both, because the port's contract is that *any* adapter raising them
    # maps to the registry's statuses.
    assert getattr(s3_storage, name) is getattr(domain_storage, name)


def test_error_handlers_map_the_classes_the_adapter_raises() -> None:
    """The HTTP mapping must be keyed to the same classes the adapter raises.

    ``handlers.py`` translating storage failures to status codes is only
    correct while it holds the same class objects the adapter raises. Had
    ``handlers`` kept importing the adapter's private duplicates, this identity
    would fail -- which is exactly the split that once let a service's ``except
    StorageFileNotFoundError`` clause go dead.
    """
    for name in (
        "StorageError",
        "StorageUnavailableError",
        "StorageWriteError",
        "StorageReadError",
        "StorageFileNotFoundError",
        "StorageSecurityError",
    ):
        assert getattr(handlers, name) is getattr(domain_storage, name), (
            f"handlers.{name} is not the class the adapter raises"
        )


@pytest.mark.parametrize(
    ("adapter", "port"),
    [
        (S3QuarantineStore, domain_storage.QuarantineStore),
        (S3PublishedStore, domain_storage.PublishedStore),
        (S3ArtifactPromoter, domain_storage.ArtifactPromoter),
        (HmacDownloadUrlSigner, domain_signer.DownloadSigner),
    ],
    ids=lambda value: getattr(value, "__name__", str(value)),
)
def test_adapters_satisfy_their_ports_completely(adapter: type, port: type) -> None:
    """Every member of the port must be implemented by the adapter.

    ``hasattr`` rather than ``isinstance``: these classes satisfy their ports
    structurally, and the check that matters is that no member is missing --
    a missing one would be answered by the protocol's ``...`` body.
    """
    missing = [
        member
        for member in _protocol_member_names(port)
        if not hasattr(adapter, member)
    ]
    assert not missing, f"{adapter.__name__} does not implement {missing}"


def test_the_storage_adapter_itself_is_usable() -> None:
    """The concrete adapter exists and is constructible without I/O.

    boto3 client creation is offline; nothing here reaches the network. If
    this fails, every consumer of the split ports fails with it.
    """
    from app.infrastructure.storage.s3_storage import S3StorageConfig

    config = S3StorageConfig(
        endpoint_url="http://localhost:9000",
        access_key_id="test",
        secret_access_key="test",
        bucket_quarantine="q",
        bucket_published="p",
    )
    adapter = S3Storage(config)
    assert S3QuarantineStore(adapter) is not None
    assert S3PublishedStore(adapter) is not None
    assert S3ArtifactPromoter(adapter) is not None


def test_ports_expose_only_their_documented_members() -> None:
    """Guards against a port quietly growing to mirror the whole adapter.

    The point of a per-context port is that it lists what the context needs. A
    port that accumulates every attribute of the concrete adapter stops
    restricting anything, and the R2 boundary it supports stops meaning
    anything.
    """
    assert _protocol_member_names(domain_storage.QuarantineStore) == {
        "save",
        "save_stream",
        "stat",
        "exists",
        "delete",
        "open_stream",
    }
    assert _protocol_member_names(domain_storage.PublishedStore) == {
        "exists",
        "delete",
        "open",
        "presign_download",
    }
    assert _protocol_member_names(domain_storage.ArtifactPromoter) == {"promote"}
    assert _protocol_member_names(domain_signer.DownloadSigner) == {
        "create_url",
        "verify_token",
    }


def test_the_removed_generation_stays_removed() -> None:
    """The generation-1 storage stack must not come back by accident.

    The single-root ``Storage`` protocol, the filesystem adapter, the upload
    stager, and the intermediate area-based ``s3_port`` were all removed when
    generation 2 became the only generation. A resurrection would reintroduce
    exactly the split-brain this consolidation existed to end: two ports with
    the same job, one of them unwired.
    """
    repo_root = Path(__file__).resolve().parents[2]
    for gone in (
        "app/infrastructure/storage/local_storage.py",
        "app/infrastructure/storage/local_artifact_stager.py",
        "app/modules/software_management/domain/ports/s3_port.py",
        "app/modules/software_management/domain/ports/artifact_stager.py",
        "app/modules/software_management/domain/ports/malware_scanner.py",
    ):
        assert not (repo_root / gone).exists(), f"{gone} is back"

    assert not hasattr(domain_storage, "Storage"), (
        "the legacy single-root Storage protocol is back in the port module"
    )
    assert not hasattr(domain_storage, "StorageArea"), (
        "StorageArea is adapter-internal now; it must not re-enter the ports"
    )
