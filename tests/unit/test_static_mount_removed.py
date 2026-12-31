"""The API must not serve a stale frontend build or ship k8s worker manifests."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_api_does_not_mount_a_static_frontend() -> None:
    source = (ROOT / "app" / "main.py").read_text(encoding="utf-8")
    assert "StaticFiles" not in source
    assert "frontend_build" not in source


def test_stale_k8s_scan_worker_manifests_are_gone() -> None:
    assert not (ROOT / "k8s" / "scan-workers.yaml").exists()
    assert not (ROOT / "k8s" / "scan-workers-keda.yaml").exists()
