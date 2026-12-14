import pytest
from fastapi import HTTPException

from app.modules.software_management.api.routers.software_router import (
    _validate_target_platform,
)


@pytest.mark.parametrize("platform", ["windows", "macos", "darwin", ""])
def test_upload_rejects_unsupported_platforms(platform: str) -> None:
    with pytest.raises(HTTPException) as exc_info:
        _validate_target_platform(platform)

    assert exc_info.value.status_code == 422
    assert "cannot be scanned or published" in exc_info.value.detail


@pytest.mark.parametrize("platform", ["linux", "LINUX", " Linux "])
def test_upload_accepts_linux_target(platform: str) -> None:
    _validate_target_platform(platform)
