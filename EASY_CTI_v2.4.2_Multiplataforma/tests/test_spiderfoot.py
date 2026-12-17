"""SpiderFoot (v2.2.0) — TESTES DE CONTRATO SIMULADOS.

Nenhum teste deste arquivo contata um SpiderFoot real: as respostas HTTP abaixo reproduzem o
formato dos endpoints do SpiderFoot 4.0 (sfwebui.py) — /ping, /startscan, /scanstatus,
/scanlist, /stopscan, /scanexportjsonmulti, /scaneventresults e /scancorrelations — e são
servidas por uma sessão HTTP falsa. A validação contra uma instância real é feita à parte
(ver RELATORIO_VALIDACAO.md).
"""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from urllib.parse import urlsplit

import pytest
import requests
from fastapi.testclient import TestClient

from cti import spiderfoot as sf
from cti import social, vault
from cti.api import app

ROOT = Path(__file__).resolve().parents[1]
DASHBOARD = ROOT / "docs" / "CTI_v2.4.2_Dashboard_Completo.html"
TARGET = "exemplo-marca.com.br"


def ev(data, event_type, module, source="", fp=0, seen="2026-12-15 10:00:00"):
    return {"data": data, "event_type": event_type, "module": module, "source_data": source or TARGET,
            "false_positive": fp, "last_seen": seen, "scan_name": "simulado", "scan_target": TARGET}


EVENTS = [
    ev("exemplo-marca-login.com", "SIMILARDOMAIN", "sfp_dnstwist"),
    ev("exemplo-marca-login.com", "SIMILARDOMAIN", "sfp_tldsearch"),  # duplicado entre módulos
    ev("exernplo-marca.com.br", "SIMILARDOMAIN", "sfp_dnstwist"),
    ev("Spamhaus ZEN [203.0.113.7]", "BLACKLISTED_IPADDR", "sfp_spamhaus", "203.0.113.7"),
    ev("abuse.ch Feodo Tracker [203.0.113.7]", "MALICIOUS_IPADDR", "sfp_abusech", "203.0.113.7"),
    ev("OpenPhish [phish.exemplo-marca-login.com]", "MALICIOUS_INTERNET_NAME", "sfp_openphish",
       "phish.exemplo-marca-login.com"),
    ev("vpn.exemplo-marca.com.br", "INTERNET_NAME", "sfp_crt"),
    ev("vpn.exemplo-marca.com.br:3389", "TCP_PORT_OPEN", "sfp_portscan_tcp", "vpn.exemplo-marca.com.br"),
    ev("CVE-2024-3400", "VULNERABILITY_CVE_CRITICAL", "sfp_shodan", "vpn.exemplo-marca.com.br"),
    ev("; registros brutos", "RAW_DNS_RECORDS", "sfp_dnsraw"),
    ev("falso.exemplo-marca.com.br", "INTERNET_NAME", "sfp_crt", fp=1),
]
CORRELATIONS = [["c1", "Domínio parecido com MX", "similar_domain_mx", "HIGH", "Similar domain", "desc", "logic", 2],
                ["c2", "Host em lista", "host_blacklisted", "LOW", "Blacklisted", "desc", "logic", 1]]


class FakeResp:
    def __init__(self, status=200, body=None, raw=None):
        self.status_code = status
        self._raw = raw if raw is not None else json.dumps(body).encode()

    def iter_content(self, _n):
        yield self._raw


class FakeSpiderFoot:
    """Sessão HTTP falsa que imita o contrato do SpiderFoot 4.0."""

    def __init__(self):
        self.calls: list[dict] = []
        self.scans: dict[str, dict] = {"SFSCAN01": {"name": "manual", "target": TARGET, "status": "FINISHED",
                                                     "events": list(EVENTS)}}
        self.fail: Exception | None = None
        self.override: dict[str, FakeResp] = {}
        self.export_broken = False
        self.counter = 0

    def request(self, method, url, params=None, data=None, headers=None, **kw):
        self.calls.append({"method": method, "url": url, "params": params or {}, "data": data or {},
                           "headers": headers or {}, "kw": kw})
        if self.fail:
            raise self.fail
        path = urlsplit(url).path
        if path in self.override:
            return self.override[path]
        params = params or {}
        if path == "/ping":
            return FakeResp(body=["SUCCESS", "4.0.0"])
        if path == "/startscan":
            if data["scantarget"].startswith("invalido"):
                return FakeResp(body=["ERROR", "Unrecognised target type."])
            self.counter += 1
            sid = f"NEW{self.counter:05d}"
            self.scans[sid] = {"name": data["scanname"], "target": data["scantarget"], "status": "RUNNING", "events": []}
            return FakeResp(body=["SUCCESS", sid])
        if path == "/scanlist":
            return FakeResp(body=[[k, v["name"], v["target"], "2026-12-15 09:00:00", "2026-12-15 09:00:01", "", v["status"],
                                   len(v["events"]), {"HIGH": 1, "MEDIUM": 0, "LOW": 1, "INFO": 0}] for k, v in self.scans.items()])
        sid = params.get("id") or params.get("ids")
        scan = self.scans.get(sid)
        if path == "/scanstatus":
            if not scan:
                return FakeResp(body=[])
            return FakeResp(body=[scan["name"], scan["target"], "2026-12-15 09:00:00", "2026-12-15 09:00:01",
                                  "2026-12-15 09:30:00", scan["status"], {"HIGH": 1, "MEDIUM": 0, "LOW": 1, "INFO": 0}])
        if path == "/stopscan":
            if not scan:
                return FakeResp(404, {"error": {"http_status": "404", "message": f"Scan {sid} does not exist"}})
            if scan["status"] == "FINISHED":
                return FakeResp(400, {"error": {"http_status": "400", "message": f"Scan {sid} has already finished."}})
            scan["status"] = "ABORT-REQUESTED"
            return FakeResp(body="")
        if path == "/scanexportjsonmulti":
            if self.export_broken:
                return FakeResp(500, raw=b"<html>500</html>")
            return FakeResp(body=scan["events"] if scan else [])
        if path == "/scaneventresults":
            rows = [[e["last_seen"], e["data"].replace("&", "&amp;"), e["source_data"], e["module"], 100, 100, 0, "h",
                     e["false_positive"], 0, e["event_type"]] for e in (scan or {}).get("events", [])]
            return FakeResp(body=rows)
        if path == "/scancorrelations":
            return FakeResp(body=CORRELATIONS if scan else [])
        return FakeResp(404, {"error": {"http_status": "404", "message": "Not Found"}})


@pytest.fixture
def fake(monkeypatch):
    fake = FakeSpiderFoot()
    monkeypatch.setenv("CTI_SPIDERFOOT_ENABLED", "true")
    monkeypatch.setenv("CTI_SPIDERFOOT_URL", "http://127.0.0.1:5001")
    monkeypatch.setattr(sf, "_session_factory", lambda: fake)
    return fake


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def _admin() -> dict:
    return {"X-Admin-Token": vault.initialize("senha-administrativa-forte")}


# ============================================================================ normalização e deduplicação
def test_normalization_model_classification_and_dedupe():
    out = sf.normalize_events(sf._raw_from_rows(EVENTS), "SFSCAN01", TARGET)
    findings = {f["content"]: f for f in out["findings"]}
    for f in out["findings"]:
        assert set(f) == {"id", "source", "timestamp", "type", "content", "classification", "evidence", "confidence", "metadata"}
        assert f["source"] == "spiderfoot" and f["classification"] in sf.CLASSIFICATIONS and 0 <= f["confidence"] <= 100
    look = findings["exemplo-marca-login.com"]
    assert look["type"] == "dominio_parecido" and look["metadata"]["modules"] == ["sfp_dnstwist", "sfp_tldsearch"]
    assert look["metadata"]["severity"] == "alto" and look["metadata"]["phishing_words"] == ["login"]
    assert findings["exernplo-marca.com.br"]["classification"] == "não verificado"
    ip = findings["203.0.113.7"]
    assert ip["type"] == "ioc" and ip["classification"] == "confirmado"  # duas fontes independentes
    assert ip["metadata"]["indicator_type"] == "ipv4"
    single = findings["phish.exemplo-marca-login.com"]
    assert single["classification"] == "suspeito" and single["classification"] != "confirmado"
    assert any("uma fonte" in e for e in single["evidence"])
    assert findings["vpn.exemplo-marca.com.br"]["type"] == "ativo_exposto"
    assert findings["vpn.exemplo-marca.com.br:3389"]["metadata"]["severity"] == "alto"
    assert findings["CVE-2024-3400"]["type"] == "vulnerabilidade"
    assert findings["CVE-2024-3400"]["classification"] == "não verificado"
    assert out["ignored"] == {"false_positive": 1, "raw_or_noise": 1, "invalid": 0}
    assert len(out["findings"]) == 7
    new, repeated = sf.dedupe(out["findings"] + out["findings"][:2], [out["findings"][0]["id"]])
    assert len(new) == 6 and len(repeated) == 1


def test_single_malicious_source_is_never_confirmed():
    raw = sf._raw_from_rows([ev("Lista X [198.51.100.9]", "MALICIOUS_IPADDR", "sfp_x", "198.51.100.9")] * 3)
    (f,) = sf.normalize_events(raw, "S1", TARGET)["findings"]
    assert f["classification"] == "suspeito" and f["confidence"] <= 50


def test_eventresults_rows_are_unescaped_and_parsed():
    rows = [["2026-12-15 10:00:00", "a&amp;b.exemplo.com", "src", "sfp_crt", 80, 100, 0, "h", 0, 0, "INTERNET_NAME"]]
    (raw,) = sf._raw_from_rows(rows)
    assert raw["data"] == "a&b.exemplo.com" and raw["event_type"] == "INTERNET_NAME" and raw["confidence"] == 80


def test_base_url_policy():
    assert sf.validate_base_url("http://127.0.0.1:5001/") == "http://127.0.0.1:5001"
    assert sf.validate_base_url("http://localhost:5001")
    assert sf.validate_base_url("https://10.1.2.3:5001/spiderfoot")
    for bad in ("ftp://127.0.0.1:5001", "http://user:pw@127.0.0.1:5001", "http://127.0.0.1:5001/?x=1", "nada"):
        with pytest.raises(ValueError):
            sf.validate_base_url(bad)
    with pytest.raises(ValueError, match="ALLOW_REMOTE_URL"):
        sf.validate_base_url("http://8.8.8.8:5001")
    assert sf.validate_base_url("https://8.8.8.8:5001", allow_remote=True)


# ============================================================================ perfis e travas
def test_passive_profile_is_default_and_has_no_active_modules(fake, monkeypatch, client):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    r = client.post("/api/spiderfoot/scans", json={"target": "https://www.Exemplo-Marca.com.br/x"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["profile"] == "passivo" and body["target"] == "www.exemplo-marca.com.br" and body["term"] == "exemplo-marca"
    call = [c for c in fake.calls if c["url"].endswith("/startscan")][-1]
    modules = set(call["data"]["modulelist"].split(","))
    assert modules == set(sf.PASSIVE_MODULES) and not modules & set(sf.ACTIVE_MODULES)
    assert call["headers"]["Accept"] == "application/json" and call["kw"]["allow_redirects"] is False
    assert call["method"] == "POST" and call["data"]["usecase"] == ""


def test_module_outside_profile_is_rejected(fake, monkeypatch, client):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    r = client.post("/api/spiderfoot/scans", json={"target": TARGET, "modules": ["sfp_portscan_tcp"]})
    assert r.status_code == 422
    assert client.post("/api/spiderfoot/scans", json={"target": TARGET, "profile": "agressivo"}).status_code == 422
    assert client.post("/api/spiderfoot/scans", json={"target": "não é domínio"}).status_code == 422


@pytest.mark.parametrize("flag,scope,admin,confirm", [
    (False, True, True, True), (True, False, True, True), (True, True, False, True), (True, True, True, False),
    (False, False, False, False)])
def test_active_profile_blocked_without_all_guards(fake, monkeypatch, client, flag, scope, admin, confirm):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    monkeypatch.setenv("CTI_SPIDERFOOT_ALLOW_ACTIVE", "true" if flag else "false")
    headers = _admin()
    if scope:
        assert client.post("/api/spiderfoot/scope", json={"domain": TARGET}, headers=headers).status_code == 200
    r = client.post("/api/spiderfoot/scans", json={"target": TARGET, "profile": "ativo", "confirm_active": confirm},
                    headers=headers if admin else {})
    assert r.status_code == 403
    assert "Perfil ativo bloqueado" in r.json()["detail"]
    assert not [c for c in fake.calls if c["url"].endswith("/startscan")]


def test_active_profile_allowed_with_flag_scope_and_admin_confirmation(fake, monkeypatch, client):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    monkeypatch.setenv("CTI_SPIDERFOOT_ALLOW_ACTIVE", "true")
    headers = _admin()
    # v2.3.0: escopo com comprovação de autorização válida + nome do alvo digitado
    client.post("/api/spiderfoot/scope", json={"domain": TARGET, "note": "autorização por escrito", "responsible": "CISO Exemplo",
                                               "reference": "CHAMADO-123", "valid_until": "2099-12-31"}, headers=headers)
    r = client.post("/api/spiderfoot/scans", json={"target": "vpn." + TARGET, "profile": "ativo", "confirm_active": True,
                                                   "confirm_target": "vpn." + TARGET}, headers=headers)
    assert r.status_code == 200, r.text
    modules = set([c for c in fake.calls if c["url"].endswith("/startscan")][-1]["data"]["modulelist"].split(","))
    assert "sfp_portscan_tcp" in modules


def test_scope_crud_requires_admin(client):
    assert client.post("/api/spiderfoot/scope", json={"domain": TARGET}).status_code == 401
    headers = _admin()
    assert client.post("/api/spiderfoot/scope", json={"domain": TARGET}, headers=headers).status_code == 200
    assert client.post("/api/spiderfoot/scope", json={"domain": TARGET}, headers=headers).status_code == 409
    assert client.post("/api/spiderfoot/scope", json={"domain": "localhost"}, headers=headers).status_code == 422
    assert [s["domain"] for s in client.get("/api/spiderfoot/scope").json()["scope"]] == [TARGET]
    assert sf.in_scope("app." + TARGET) and not sf.in_scope("outro.com.br")
    assert client.delete("/api/spiderfoot/scope", params={"domain": TARGET}).status_code == 401
    assert client.delete("/api/spiderfoot/scope", params={"domain": TARGET}, headers=headers).status_code == 200
    assert client.delete("/api/spiderfoot/scope", params={"domain": TARGET}, headers=headers).status_code == 404


# ============================================================================ API: estados e erros
def test_status_disabled_by_default_and_test_conflict(client, monkeypatch):
    # v2.3.0: SpiderFoot e perfil ativo habilitados por padrão; desligar pelo .env continua funcionando
    body = client.get("/api/spiderfoot/status").json()
    assert body["enabled"] is True and body["status"] == "habilitado" and body["default_profile"] == "passivo"
    assert body["allow_active"] is True and body["url"] == "http://127.0.0.1:5001" and body["key_required"] is False
    monkeypatch.setenv("CTI_SPIDERFOOT_ENABLED", "false")
    st = client.get("/api/spiderfoot/status")
    assert st.status_code == 200 and st.json()["status"] == "desativado"
    assert client.post("/api/spiderfoot/test").status_code == 409
    assert client.post("/api/spiderfoot/scans", json={"target": TARGET}).status_code == 409


def test_connection_test_records_last_run(fake, client):
    r = client.post("/api/spiderfoot/test")
    assert r.status_code == 200 and r.json()["version"] == "4.0.0"
    st = client.get("/api/spiderfoot/status").json()
    assert st["status"] == "habilitado" and st["last_run"]["ok"] is True and st["last_run"]["action"] == "teste"


def test_unreachable_spiderfoot_returns_502_and_local_list(fake, client):
    fake.fail = requests.ConnectionError("recusado")
    r = client.post("/api/spiderfoot/test")
    assert r.status_code == 502 and "inacessível" in r.json()["detail"]
    assert client.get("/api/spiderfoot/status").json()["last_error"]["action"] == "teste"
    scans = client.get("/api/spiderfoot/scans")
    assert scans.status_code == 200 and scans.json()["remote"]["ok"] is False
    assert client.get("/api/spiderfoot/scans/SFSCAN01/results").status_code == 502
    fake.fail = requests.Timeout()
    assert "Tempo limite" in client.post("/api/spiderfoot/test").json()["detail"]


@pytest.mark.parametrize("resp", [FakeResp(raw=b"<html>login</html>"), FakeResp(body={"inesperado": True}),
                                  FakeResp(302, raw=b""), FakeResp(401, raw=b""), FakeResp(500, raw=b"erro")])
def test_unexpected_responses_return_502(fake, client, resp):
    fake.override["/ping"] = resp
    assert client.post("/api/spiderfoot/test").status_code == 502


def test_public_url_is_blocked_by_policy(fake, monkeypatch, client):
    monkeypatch.setenv("CTI_SPIDERFOOT_URL", "http://8.8.8.8:5001")
    assert client.get("/api/spiderfoot/status").json()["status"] == "url_bloqueada"
    assert client.post("/api/spiderfoot/test").status_code == 409
    assert not fake.calls


def test_start_requires_external_lookups_and_maps_rejection(fake, monkeypatch, client):
    assert client.post("/api/spiderfoot/scans", json={"target": TARGET}).status_code == 409
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    r = client.post("/api/spiderfoot/scans", json={"target": "invalido.com.br"})
    assert r.status_code == 400 and "recusou" in r.json()["detail"]
    fake.override["/startscan"] = FakeResp(body={"x": 1})
    assert client.post("/api/spiderfoot/scans", json={"target": TARGET}).status_code == 502


def test_scan_status_list_stop_and_not_found(fake, monkeypatch, client):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    sid = client.post("/api/spiderfoot/scans", json={"target": TARGET, "term": "Exemplo Marca"}).json()["scan_id"]
    st = client.get(f"/api/spiderfoot/scans/{sid}")
    assert st.status_code == 200 and st.json()["status"] == "RUNNING" and st.json()["profile"] == "passivo"
    listed = client.get("/api/spiderfoot/scans").json()
    assert listed["remote"]["ok"] is True and {s["scan_id"] for s in listed["scans"]} >= {sid, "SFSCAN01"}
    assert next(s for s in listed["scans"] if s["scan_id"] == sid)["origin"] == "cti"
    assert client.post(f"/api/spiderfoot/scans/{sid}/stop").json()["status"] == "ABORT-REQUESTED"
    assert client.post("/api/spiderfoot/scans/SFSCAN01/stop").status_code == 409
    assert client.post("/api/spiderfoot/scans/NAOEXISTE/stop").status_code == 404
    assert client.get("/api/spiderfoot/scans/NAOEXISTE").status_code == 404
    assert client.get("/api/spiderfoot/scans/inv%C3%A1lido!").status_code == 422


def test_results_correlations_and_fallback(fake, client):
    r = client.get("/api/spiderfoot/scans/SFSCAN01/results")
    assert r.status_code == 200
    body = r.json()
    assert body["summary"]["total"] == 7 and body["summary"]["dedupe"] == {"new": 7, "known": 0}
    again = client.get("/api/spiderfoot/scans/SFSCAN01/results").json()
    assert again["summary"]["dedupe"] == {"new": 0, "known": 7}
    local = client.get("/api/spiderfoot/scans/SFSCAN01/results", params={"local": True}).json()
    assert local["source"] == "local" and local["summary"]["total"] == 7
    fake.export_broken = True
    assert client.get("/api/spiderfoot/scans/SFSCAN01/results").json()["summary"]["total"] == 7
    corr = client.get("/api/spiderfoot/scans/SFSCAN01/correlations").json()
    assert corr["count"] == 2 and corr["by_risk"] == {"HIGH": 1, "LOW": 1}
    assert corr["correlations"][0]["classification"] == "suspeito"
    assert client.get("/api/spiderfoot/scans/NAOEXISTE/correlations").status_code == 404
    fake.override["/scancorrelations"] = FakeResp(body={"x": 1})
    assert client.get("/api/spiderfoot/scans/SFSCAN01/correlations").status_code == 502


# ============================================================================ importação
def test_import_flow_brand_official_takedown_history_and_posture(fake, client):
    r = client.post("/api/spiderfoot/scans/SFSCAN01/import", json={})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["term"] == "exemplo-marca" and body["brand"]["imported"] == 2 and body["brand"]["baseline"] is True
    assert body["brand"]["new"] == 0
    assert body["investigations"] == {"imported": 2, "duplicates": 0, "skipped": 0}
    assert body["posture"]["assets"] == 2 and body["posture"]["vulnerabilities"] == 1
    items = client.get("/api/spiderfoot/lookalikes", params={"term": "exemplo-marca"}).json()["items"]
    assert {i["handle"] for i in items} == {"exemplo-marca-login.com", "exernplo-marca.com.br"}
    assert not any(i["new"] for i in items)
    hist = client.get("/api/social/history", params={"term": "exemplo-marca", "kind": "site"}).json()["items"]
    assert {i["platform"] for i in hist} == {sf.PLATFORM_LABEL}

    # segunda importação: apenas o domínio inédito recebe 🆕
    fake.scans["SFSCAN02"] = {"name": "manual 2", "target": TARGET, "status": "FINISHED",
                              "events": EVENTS + [ev("exemplo-marca-pix.net", "SIMILARDOMAIN", "sfp_dnstwist")]}
    second = client.post("/api/spiderfoot/scans/SFSCAN02/import", json={}).json()
    assert second["brand"]["new"] == 1 and second["brand"]["baseline"] is False
    assert second["investigations"] == {"imported": 0, "duplicates": 2, "skipped": 0}  # deduplicados por id estável
    items = {i["handle"]: i for i in client.get("/api/spiderfoot/lookalikes").json()["items"]}
    assert items["exemplo-marca-pix.net"]["new"] is True and items["exemplo-marca-pix.net"]["severity"] == "alto"
    assert items["exernplo-marca.com.br"]["new"] is False

    # Marcar como oficial reaproveita o fluxo de perfis oficiais do monitoramento de marca
    assert client.post("/api/social/official", json={"term": "exemplo-marca", "value": "exernplo-marca.com.br"}).status_code == 200
    items = {i["handle"]: i for i in client.get("/api/spiderfoot/lookalikes").json()["items"]}
    assert items["exernplo-marca.com.br"]["official"] is True and items["exernplo-marca.com.br"]["severity"] == "informativo"

    # Abrir takedown reaproveita a criação de casos existente
    look = items["exemplo-marca-login.com"]
    case = client.post("/api/takedown/cases", json={"term": "exemplo-marca", "target": look["handle"], "kind": "site",
                                                    "platform": "SpiderFoot", "severity": look["severity"],
                                                    "evidence": ["Domínio parecido detectado pelo SpiderFoot"],
                                                    "source_id": look["id"]})
    assert case.status_code == 200 and case.json()["platform"] == "SpiderFoot" and case.json()["status"] == "novo"

    # IOCs no histórico: duas fontes → alto; uma fonte → médio (suspeito, nunca confirmado)
    inv = {i["indicator"]: i for i in client.get("/api/investigations").json()}
    assert inv["203.0.113.7"]["verdict"] == "alto" and inv["phish.exemplo-marca-login.com"]["verdict"] == "médio"
    assert len([i for i in inv.values()]) == 2

    ctx = client.get("/api/spiderfoot/posture-context", params={"domain": TARGET}).json()
    assert ctx["count"] == {"assets": 2, "vulnerabilities": 1}
    assert client.get("/api/spiderfoot/posture-context", params={"domain": "x"}).status_code == 422


def test_import_of_running_scan_conflicts_unless_partial(fake, client):
    fake.scans["RUN1"] = {"name": "em andamento", "target": TARGET, "status": "RUNNING", "events": EVENTS[:3]}
    assert client.post("/api/spiderfoot/scans/RUN1/import", json={}).status_code == 409
    r = client.post("/api/spiderfoot/scans/RUN1/import", json={"partial": True, "term": "Exemplo Marca"})
    assert r.status_code == 200 and r.json()["partial"] is True and r.json()["term"] == "Exemplo Marca"
    assert client.post("/api/spiderfoot/scans/NAOEXISTE/import", json={}).status_code == 404


def test_migration_preserves_existing_database(tmp_path, monkeypatch):
    db = tmp_path / "legado.db"
    monkeypatch.setenv("CTI_DB_PATH", str(db))
    with sqlite3.connect(db) as conn:
        conn.executescript("""
        CREATE TABLE investigations (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, indicator TEXT NOT NULL,
         indicator_type TEXT NOT NULL, score INTEGER NOT NULL, verdict TEXT NOT NULL, summary TEXT NOT NULL, evidence_json TEXT NOT NULL);
        INSERT INTO investigations VALUES (1,'2026-01-01','8.8.8.8','ipv4',0,'baixo','antigo','{}');
        CREATE TABLE spiderfoot_scans (scan_id TEXT PRIMARY KEY, name TEXT NOT NULL, target TEXT NOT NULL, profile TEXT NOT NULL,
         modules_json TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
        INSERT INTO spiderfoot_scans VALUES ('OLD1','antigo','exemplo.com','passivo','[]','FINISHED','2026-01-01','2026-01-01');
        """)
    assert sf.list_scope() == []
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT summary FROM investigations WHERE id=1").fetchone()[0] == "antigo"
        cols = {r[1] for r in conn.execute("PRAGMA table_info(spiderfoot_scans)")}
        assert {"origin", "imported_at", "summary_json", "term"} <= cols
        assert conn.execute("SELECT origin FROM spiderfoot_scans WHERE scan_id='OLD1'").fetchone()[0] == "cti"
        assert conn.execute("SELECT value FROM spiderfoot_meta WHERE key='schema_version'").fetchone()[0] == sf.SCHEMA_VERSION
    assert sf.local_scans()[0]["scan_id"] == "OLD1"


def test_vault_credentials_are_sent_as_auth_and_never_returned(fake, client):
    headers = _admin()
    assert client.put("/api/admin/secrets/SPIDERFOOT_CREDENTIALS", json={"value": "analista:senha-sf-123"},
                      headers=headers).status_code == 200
    assert client.post("/api/admin/secrets/SPIDERFOOT_CREDENTIALS/test", headers=headers).status_code == 200
    auth = fake.calls[-1]["kw"]["auth"]
    assert isinstance(auth, requests.auth.HTTPDigestAuth) and auth.username == "analista"
    st = client.get("/api/spiderfoot/status")
    assert st.json()["credentials_configured"] is True and "senha-sf-123" not in st.text


# ============================================================================ CLI e dashboard HTML
def test_cli_spiderfoot_commands(fake, monkeypatch, capsys):
    from cti import cli
    monkeypatch.setattr("sys.argv", ["cti", "spiderfoot-scan", TARGET])
    assert cli.main() == 4  # consultas externas desativadas no ambiente de teste
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    assert cli.main() == 0
    assert '"profile": "passivo"' in capsys.readouterr().out
    monkeypatch.setattr("sys.argv", ["cti", "spiderfoot-scan", TARGET, "--perfil", "ativo"])
    assert cli.main() == 3
    monkeypatch.setattr("sys.argv", ["cti", "spiderfoot-import", "SFSCAN01"])
    assert cli.main() == 0
    assert '"imported": 2' in capsys.readouterr().out


def _routes() -> set[tuple[str, str]]:
    return {(m, r.path) for r in app.routes for m in getattr(r, "methods", set()) or set()}


def test_dashboard_spiderfoot_buttons_reference_existing_endpoints():
    html = DASHBOARD.read_text(encoding="utf-8")
    table = re.search(r"const SF=\{(.*?)\};", html, re.S).group(1)
    pairs = re.findall(r"(\w+):'(GET|POST|DELETE|PUT) (/api/[^']+)'", table)
    assert len(pairs) >= 16
    routes = _routes()
    missing = [(k, m, p) for k, m, p in pairs if (m, p) not in routes]
    assert not missing, missing
    used = set(re.findall(r"sfCall\('(\w+)'", html))
    assert used <= {k for k, _, _ in pairs} and {"test", "start", "stop", "results", "correlations", "import",
                                                 "lookalikes", "official", "takedown", "scopeAdd", "scopeDel",
                                                 "postureContext"} <= used
    for button in ("sfTest", "sfTest2", "sfStart", "sfScopeAdd", "sfScansLoad", "sfLaLoad", "sfLaExport", "sfExport",
                   "postureSf"):
        assert f'id="{button}"' in html and f"$('{button}').onclick" in html
    actions = set(re.findall(r"data-sfa=\"(\w+)\"", html)) | set(re.findall(r"\['(\w+)','[^']+'\]", html))
    assert {"status", "results", "correlations", "import", "stop", "official", "takedown", "scopeDel"} <= actions
    assert "Domínios parecidos (SpiderFoot)" in html and "Marcar como oficial" in html and "Abrir takedown" in html
    assert 'data-page="spiderfoot"' in html and "Exportar JSON" in html
    assert "Security" + "Scorecard" not in html


def test_helper_scripts_bind_loopback_and_installers_do_not_require_spiderfoot():
    linux = (ROOT / "scripts" / "spiderfoot_ubuntu.sh").read_text(encoding="utf-8")
    windows = (ROOT / "scripts" / "spiderfoot_windows.ps1").read_text(encoding="utf-8")
    for text in (linux, windows):
        assert "127\\.0\\.0\\.1|localhost" in text and "0.0.0.0" not in text
        assert "smicallef/spiderfoot" in text and "venv" in text
    assert '-p "127.0.0.1:${SF_PORT}:5001"' in linux
    for name in ("install_ubuntu.sh", "install_windows.ps1", "requirements.txt", "scripts/start_ubuntu.sh",
                 "scripts/start_windows.ps1"):
        assert "spiderfoot" not in (ROOT / name).read_text(encoding="utf-8").lower()
