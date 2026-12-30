from __future__ import annotations

from dataclasses import dataclass
from typing import BinaryIO


@dataclass(frozen=True, slots=True)
class ArtifactStreamUpload:
    """An incoming upload handed to quarantine storage as an opaque stream.

    The upload pipeline does three things before a domain artifact exists:
    persist the bytes, hash them so the artifact can be verified later, and
    bound their size so an oversized upload is refused before it fills the
    store. All three are I/O the storage adapter owns -- ``QuarantineStore.
    save_stream`` performs bounded reads, hashing, size enforcement, and
    cleanup of a partial object -- so this value deliberately never names an
    application staging file. The router wraps each ``UploadFile.file`` in one
    of these and passes it through; there is no temp file between the request
    and the store.
    """

    filename: str
    content_type: str | None
    stream: BinaryIO
