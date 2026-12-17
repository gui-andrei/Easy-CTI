"""Endpoints da v1.9.0: alertas oficiais e contexto de internet."""
from fastapi.testclient import TestClient
from cti.api import app


def test_alerts_and_internet_need_external_lookups():
    with TestClient(app) as c:
        assert c.get('/api/alerts').status_code == 409
        assert c.get('/api/internet').status_code == 409


def test_alert_sources_listed():
    with TestClient(app) as c:
        src = c.get('/api/alerts/sources').json()['sources']
        assert set(src) == {'certbr', 'ctir', 'cisc', 'certeu', 'cvenow'}
        assert all(v['url'].startswith('https://') for v in src.values())


def test_internet_bad_country_is_400(monkeypatch):
    monkeypatch.setenv('CTI_EXTERNAL_LOOKUPS', 'true')
    with TestClient(app) as c:
        assert c.get('/api/internet', params={'country': 'Brasil'}).status_code in (400, 422)
