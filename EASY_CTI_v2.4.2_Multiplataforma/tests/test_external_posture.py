"""External Security Posture: pontuação própria, ativos e histórico."""
from fastapi.testclient import TestClient
import pytest

from cti import external_posture as posture
from cti.api import app


def _mock_local(monkeypatch):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    monkeypatch.setattr(posture, "_discover_assets", lambda domain, maximum: [
        {"asset": domain, "asset_type": "domain", "source": "root"},
        {"asset": "vpn." + domain, "asset_type": "domain", "source": "certificate_transparency"},
    ])
    monkeypatch.setattr(posture, "_dns_records", lambda domain: {
        "A": ["203.0.113.10"], "AAAA": [], "MX": ["10 mail.example.com."], "NS": ["ns1.example.com."],
        "TXT": [], "CAA": [], "DS": [], "DMARC": [], "SPF": [],
    })
    monkeypatch.setattr(posture, "_resolve_ips", lambda host: ["8.8.8.8"])
    monkeypatch.setattr(posture, "_tls_info", lambda host: {
        "reachable": True, "valid": True, "protocol": "TLSv1.3", "days_remaining": 70,
    })
    monkeypatch.setattr(posture, "_internetdb", lambda ip: {
        "ports": [443, 3389], "vulns": ["CVE-2025-12345"], "hostnames": [], "cpes": [],
    })


def test_domain_validation():
    assert posture.normalize_domain("https://Example.COM/path") == "example.com"
    for value in ("localhost", "127.0.0.1", "bad domain", "http://localhost"):
        with pytest.raises(ValueError):
            posture.normalize_domain(value)


def test_invalid_local_dns_configuration_is_reported_without_internal_error(monkeypatch):
    import dns.exception
    import dns.resolver

    def broken_resolver(*_args, **_kwargs):
        raise dns.exception.DNSException("resolv.conf inválido")

    monkeypatch.setattr(dns.resolver, "Resolver", broken_resolver)
    with pytest.raises(RuntimeError, match="Configuração DNS local inválida"):
        posture._dns_records("example.com")


def test_local_scan_score_assets_findings_and_history(monkeypatch):
    _mock_local(monkeypatch)
    result = posture.scan_domain("example.com", "local")
    assert 0 <= result["score"] < 100
    assert result["provider"] == "local"
    assert result["asset_count"] == 2
    assert result["cve_count"] == 1
    assert any(f["category"] == "vulnerability" for f in result["findings"])
    assert any(f["category"] == "exposure" for f in result["findings"])
    assert posture.latest("example.com")["scan_id"] == result["scan_id"]
    assert posture.history("example.com")
    assert len(posture.assets(result["scan_id"])) == 2
    assert posture.findings(result["scan_id"])


def test_local_score_is_authoritative(monkeypatch):
    _mock_local(monkeypatch)
    result = posture.scan_domain("example.org")
    assert result["provider"] == "local"
    assert result["score"] == 100 - sum(result["score_factors"].values())
    assert result["methodology"].startswith("Pontuação própria")


def test_only_local_provider_is_supported():
    with pytest.raises(ValueError, match="pontuação própria"):
        posture.add_target("example.net", "remote")


def test_targets_crud():
    saved = posture.add_target("Example.COM")
    assert saved["domain"] == "example.com"
    assert saved["provider"] == "local"
    assert any(t["domain"] == "example.com" for t in posture.list_targets())
    assert posture.remove_target("example.com")["removed"] is True


def test_api_rejects_scan_when_external_lookups_disabled():
    with TestClient(app) as client:
        response = client.post("/api/posture/scan", json={"domain": "example.com", "provider": "local"})
    assert response.status_code == 409


def test_api_status_and_targets():
    with TestClient(app) as client:
        assert client.get("/api/posture/status").status_code == 200
        assert client.get("/api/posture/targets").status_code == 200
