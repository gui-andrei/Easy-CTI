"""Regressões introduzidas na v2.1.1 (inicialização, diagnóstico e dashboard principal), atualizadas para a v2.3.0."""
from __future__ import annotations

import socket
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cti import __version__
from cti.api import app
from cti.config import settings
from cti.runtime import doctor_report, port_available

ROOT = Path(__file__).resolve().parents[1]


def test_version_and_dashboard_filename():
    assert __version__ == "2.4.2"
    assert (ROOT / "docs" / "CTI_v2.4.2_Dashboard_Completo.html").is_file()
    assert not (ROOT / "docs" / "CTI_v2.1.1_Dashboard_Completo.html").exists()
    assert (ROOT / "VERSION").read_text(encoding="utf-8").strip() == __version__


def test_root_redirects_to_dashboard_and_dashboard_has_security_headers():
    with TestClient(app) as client:
        root = client.get("/", follow_redirects=False)
        page = client.get("/dashboard")
    assert root.status_code == 307
    assert root.headers["location"] == "/dashboard"
    assert page.status_code == 200
    assert page.headers["cache-control"] == "no-store"
    assert page.headers["x-content-type-options"] == "nosniff"
    assert page.headers["x-frame-options"] == "DENY"


def test_health_advertises_primary_routes():
    with TestClient(app) as client:
        body = client.get("/health").json()
    assert body["status"] == "ok"
    assert body["version"] == "2.4.2"
    assert body["dashboard"] == "/dashboard"
    assert body["api_docs"] == "/docs"


def test_same_port_is_rejected(monkeypatch):
    monkeypatch.setenv("CTI_API_PORT", "8091")
    monkeypatch.setenv("CTI_DASHBOARD_PORT", "8091")
    with pytest.raises(RuntimeError, match="precisam ser diferentes"):
        settings().validate_network_binding()


def test_v211_default_ports(monkeypatch):
    monkeypatch.delenv("CTI_API_PORT", raising=False)
    monkeypatch.delenv("CTI_DASHBOARD_PORT", raising=False)
    cfg = settings()
    assert (cfg.api_port, cfg.dashboard_port) == (8091, 8506)


def test_runtime_doctor_without_port_probe():
    report = doctor_report(check_ports=False)
    assert report["version"] == "2.4.2"
    assert report["ok"] is True
    assert all(item["ok"] for item in report["checks"])


def test_port_available_detects_bound_listener():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.listen()
    try:
        assert port_available("127.0.0.1", port) is False
    finally:
        listener.close()
    assert port_available("127.0.0.1", port) is True


def test_cross_platform_wrappers_and_migrations_exist():
    expected = [
        "start_windows.cmd", "stop_windows.cmd", "status_windows.cmd",
        "start_ubuntu.sh", "stop_ubuntu.sh", "status_ubuntu.sh",
        "scripts/migrate_windows.ps1", "scripts/migrate_ubuntu.sh",
    ]
    assert all((ROOT / name).is_file() for name in expected)


def test_launchers_use_distinct_new_defaults_and_partial_failure_policy():
    windows = (ROOT / "scripts" / "start_windows.ps1").read_text(encoding="utf-8")
    linux = (ROOT / "scripts" / "start_ubuntu.sh").read_text(encoding="utf-8")
    for text in (windows, linux):
        assert "8091" in text and "8506" in text
        assert "CTI_START_STREAMLIT" in text
        assert "dashboard" in text.lower()
    assert "API e o dashboard HTML permanecem disponíveis" in windows
    assert "API e dashboard HTML permanecem disponíveis" in linux


def test_v211_external_lookups_default_enabled(monkeypatch):
    monkeypatch.delenv("CTI_EXTERNAL_LOOKUPS", raising=False)
    assert settings().external_lookups is True
