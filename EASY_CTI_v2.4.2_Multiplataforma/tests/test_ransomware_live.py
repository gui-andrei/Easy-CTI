"""ransomware.live PRO/v2 (v2.3.0) — TESTES DE CONTRATO SIMULADOS.

Nenhum teste contata o ransomware.live: uma sessão HTTP falsa devolve respostas SIMULADAS. Os nomes de
campos da API PRO não foram verificados com chave real; por isso os parsers são testados com vários
formatos plausíveis. Vítimas são fictícias ("Empresa Exemplo Ltda").
"""
import json

import pytest
import requests
from fastapi.testclient import TestClient

from cti import ransomware_live as rl, underground as ug
from cti.api import app
from cti.knowledge import graph, stix

GROUPS = [{"name": "grupoexemplo", "description": "Perfil simulado. Site em http://abcdefghijklmnop.onion/blog",
           "lastseen": "2026-12-14 10:00:00", "firstseen": "2024-01-02", "victims": 12,
           "ttps": [{"tactic": "Impact", "techniques": [{"technique_id": "T1486"}, {"technique_id": "T1490"}]}],
           "tools": {"RMM-Tools": ["AnyDesk"], "Exfiltration": ["Rclone"]}},
          {"group_name": "outrogrupo", "last_discovered": "2026-12-01"}]
VICTIMS = {"victims": [
    {"victim": "Empresa Exemplo Ltda", "group": "grupoexemplo", "country": "BR", "activity": "Manufatura",
     "attackdate": "2026-12-10 00:00:00", "discovered": "2026-12-12 08:00:00", "domain": "empresa-exemplo.com.br",
     "url": "https://www.ransomware.live/id/abc", "claim_url": "http://xyz.onion/leak"},
    {"post_title": "Comercio Ficticio SA de CV", "group_name": "outrogrupo", "country_code": "mx", "sector": "Varejo",
     "published": "2026-12-11T12:00:00Z"},
    {"victim": "Sample Corp Inc", "group": "grupoexemplo", "country": "US", "activity": "Tecnologia", "discovered": "2026-12-09"}]}
IOCS = {"group": "grupoexemplo", "iocs": {"ip": ["203.0.113.66", "999.1.1.1"], "domain": ["c2-exemplo.net", "leak.onion"],
                                          "sha256": ["d" * 64], "url": ["javascript:alert(1)"]}}


class Resp:
    def __init__(self, body, status=200, headers=None):
        self.body = json.dumps(body).encode() if not isinstance(body, bytes) else body
        self.status_code, self.headers = status, headers or {}

    def iter_content(self, n):
        yield self.body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(response=self)


class Session:
    def __init__(self, routes=None):
        self.calls, self.routes = [], routes or {}

    def get(self, url, params=None, headers=None, **kw):
        self.calls.append({"url": url, "params": params, "headers": headers or {}, "kw": kw})
        assert url.startswith(("https://api-pro.ransomware.live/", "https://api.ransomware.live/v2/")), url
        for frag, resp in self.routes.items():
            if frag in url:
                return resp() if callable(resp) else resp
        if url.endswith("/groups"):
            return Resp(GROUPS, headers={"X-RateLimit-Limit": "60", "X-RateLimit-Remaining": "59"})
        if "/groups/grupoexemplo" in url or "/group/grupoexemplo" in url:
            return Resp({"group": GROUPS[0]})
        if "victims/recent" in url or "recentvictims" in url:
            return Resp(VICTIMS)
        if "victims/search" in url or "searchvictims" in url:
            return Resp(VICTIMS["victims"][:1])
        if "/iocs/" in url:
            return Resp(IOCS)
        if url.endswith("/validate"):
            return Resp({"valid": True, "plan": "free"})
        return Resp({"detail": "not found"}, 404)


def online(monkeypatch, key="chave-simulada"):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    monkeypatch.setattr(rl, "_key", lambda: key)


def test_pro_is_default_with_key_and_sends_header(monkeypatch):
    online(monkeypatch)
    s = Session()
    r = rl.groups(session=s)
    assert r["mode"] == "pro" and r["warning"] is None
    assert s.calls[0]["url"] == "https://api-pro.ransomware.live/groups"
    assert s.calls[0]["headers"]["X-API-KEY"] == "chave-simulada"
    assert s.calls[0]["kw"]["allow_redirects"] is False
    assert rl.status()["rate"]["remaining"] == "59"
    assert "chave-simulada" not in json.dumps(rl.status())


def test_v2_fallback_warns_and_respects_one_request_per_minute(monkeypatch):
    online(monkeypatch, key="")
    s = Session()
    r = rl.victims_recent(session=s)
    assert r["mode"] == "v2" and "uso pessoal" in r["warning"] and "1 req/min por endpoint" in r["warning"] and "API PRO" in r["warning"]
    assert s.calls[0]["url"] == "https://api.ransomware.live/v2/recentvictims" and "X-API-KEY" not in s.calls[0]["headers"]
    rl.victims_search("Empresa Exemplo", session=s)  # outro endpoint: permitido
    with pytest.raises(rl.RateLimited) as exc:
        rl.victims_search("Outra Empresa", session=s)  # mesmo endpoint dentro de 1 min: bloqueado localmente
    assert 1 <= exc.value.retry_after <= 60 and len(s.calls) == 2
    assert rl.status()["warning"] == rl.V2_WARNING
    monkeypatch.setenv("CTI_RANSOMWARE_V2_FALLBACK", "false")
    with pytest.raises(rl.NotConfigured):
        rl.groups(session=s)


def test_pro_429_retry_after_blocks_until_deadline(monkeypatch):
    online(monkeypatch)
    s = Session({"/groups": Resp({"detail": "rate"}, 429, {"Retry-After": "30", "X-RateLimit-Remaining": "0"})})
    with pytest.raises(rl.RateLimited) as exc:
        rl.groups(session=s)
    assert exc.value.retry_after == 30
    with pytest.raises(rl.RateLimited):
        rl.victims_recent(session=s)  # bloqueio vale para a API PRO inteira, sem nova chamada
    assert len(s.calls) == 1 and rl.status()["blocked_for_seconds"] > 0
    assert rl._retry_after("Wed, 21 Oct 2015 07:28:00 GMT") == 1 and rl._retry_after("abc") == 60


def test_local_pro_limit_60_per_minute(monkeypatch):
    online(monkeypatch)
    for _ in range(rl.PRO_LIMIT_PER_MIN):
        rl._state["pro_calls"].append(__import__("time").time())
    with pytest.raises(rl.RateLimited):
        rl.victims_recent(session=Session())


def test_tolerant_parsers_and_onion_removal():
    g = [rl.parse_group(x) for x in rl._rows({"data": GROUPS}, "groups")]
    assert [x["name"] for x in g] == ["grupoexemplo", "outrogrupo"]
    assert g[0]["techniques"] == ["T1486", "T1490"] and g[0]["tools"] == ["AnyDesk", "Rclone"]
    assert ".onion" not in json.dumps(g) and g[0]["victims"] == 12 and g[1]["last_seen"] == "2026-12-01"
    v = [rl.parse_victim(x) for x in VICTIMS["victims"]]
    assert v[1]["victim"] == "Comercio Ficticio SA de CV" and v[1]["country"] == "MX" and v[1]["sector"] == "Varejo"
    assert v[0]["link"] == "https://www.ransomware.live/id/abc" and all(x["verified"] is False for x in v)
    assert ".onion" not in json.dumps(v)
    assert rl.parse_iocs(IOCS) == [{"type": "ipv4", "value": "203.0.113.66"}, {"type": "domain", "value": "c2-exemplo.net"},
                                   {"type": "sha256", "value": "d" * 64}]
    assert rl.parse_iocs([{"type": "url", "value": "http://c2-exemplo.net/p"}, {"ioc_type": "md5", "ioc": "e" * 32}]) == [
        {"type": "url", "value": "http://c2-exemplo.net/p"}, {"type": "md5", "value": "e" * 32}]
    assert rl.parse_group({}) is None and rl.parse_victim({"group": "x"}) is None


def test_recent_victims_filtered_by_country_and_sector(monkeypatch):
    online(monkeypatch)
    r = rl.victims_recent(session=Session())
    assert r["countries"] == ["BR", "MX"] and [v["victim"] for v in r["victims"]] == ["Empresa Exemplo Ltda", "Comercio Ficticio SA de CV"]
    assert r["by_country"] == {"BR": 1, "MX": 1} and r["total_received"] == 3
    assert all(v["status"].startswith("alegação de criminosos") for v in r["victims"])
    rl.reset_limits()
    assert [v["victim"] for v in rl.victims_recent(["BR"], "manufat", session=Session())["victims"]] == ["Empresa Exemplo Ltda"]
    monkeypatch.setenv("CTI_RANSOMWARE_COUNTRIES", "US")
    rl.reset_limits()
    assert rl.victims_recent(session=Session())["countries"] == ["US"]


def test_iocs_require_pro_and_group_name_is_validated(monkeypatch):
    online(monkeypatch, key="")
    with pytest.raises(rl.NotAvailable):
        rl.iocs("grupoexemplo", session=Session())
    online(monkeypatch)
    for bad in ("../etc", "a/b", "x" * 80, "http://evil"):
        with pytest.raises(ValueError):
            rl.group(bad, session=Session())
    r = rl.iocs("GrupoExemplo", session=Session())
    assert r["count"] == 3 and r["by_type"] == {"ipv4": 1, "domain": 1, "sha256": 1}


def test_unexpected_responses(monkeypatch):
    online(monkeypatch)
    with pytest.raises(rl.AuthRejected):
        rl.groups(session=Session({"/groups": Resp({}, 401)}))
    rl.reset_limits()
    with pytest.raises(rl.RansomwareLiveError):
        rl.groups(session=Session({"/groups": Resp({}, 302, {"Location": "https://evil.example/"})}))
    rl.reset_limits()
    with pytest.raises(rl.RansomwareLiveError):
        rl.groups(session=Session({"/groups": Resp(b"<html>erro</html>")}))
    rl.reset_limits()
    assert rl.groups(session=Session({"/groups": Resp({"inesperado": True})}))["groups"] == []


def test_import_group_builds_graph_with_unverified_victims(monkeypatch):
    online(monkeypatch)
    out = rl.import_group("grupoexemplo", session=Session())
    assert out["imported"] == {"techniques": 2, "tools": 2, "iocs": 3, "victims": 2}
    n = graph.neighbors(out["intrusion_set_id"], limit=100)
    by_label = {}
    for e in n["edges"]:
        by_label.setdefault(e["label"], []).append(e)
    assert len(by_label["uses"]) == 4 and len(by_label["indicates"]) == 3
    targets = by_label["targets"]
    assert len(targets) == 2 and all(e["unverified"] and e["status"] == "não verificado" and e["confidence"] == 15 for e in targets)
    p = graph.provenance(targets[0]["id"])
    assert "Alegação de criminosos" in p["explanation"] and p["sources"][0]["source"] == "ransomware.live"
    assert graph.get_object(out["intrusion_set_id"])["type"] == "intrusion-set"
    assert stix.validate_bundle(graph.bundle([out["intrusion_set_id"]], include_neighbors=True)) == []
    m = graph.matrix(object_id=out["intrusion_set_id"], only_highlighted=True)
    assert {h["technique"] for h in m["highlighted"]} == {"T1486", "T1490"}
    # reimportar não duplica
    rl.reset_limits()
    rl.import_group("grupoexemplo", session=Session())
    assert len(graph.neighbors(out["intrusion_set_id"], limit=100)["edges"]) == len(n["edges"])


def test_underground_ransomware_uses_pro_with_key(monkeypatch):
    online(monkeypatch)
    s = Session()
    r = ug.collect("Empresa Exemplo", 30, sources=["ransomware"], session=s)
    assert r["summary"]["ransomware"] == 1 and "warning" not in r["sources"]["ransomware"]
    assert s.calls[0]["url"] == "https://api-pro.ransomware.live/victims/search" and s.calls[0]["params"] == {"q": "Empresa Exemplo"}
    online(monkeypatch, key="")
    rl.reset_limits()
    r = ug.collect("Empresa Exemplo", 30, sources=["ransomware"], session=Session())
    assert r["sources"]["ransomware"]["warning"] == rl.V2_WARNING
    r = ug.collect("Empresa Exemplo", 30, sources=["ransomware"], session=Session())
    assert r["sources"]["ransomware"]["status"] == "rate_limited"


def test_ransomware_api_status_codes(monkeypatch):
    with TestClient(app) as client:
        st = client.get("/api/ransomware/status")
        assert st.status_code == 200 and st.json()["mode"] == "off" and st.json()["countries"] == ["BR", "MX"]
        assert client.get("/api/ransomware/groups").status_code == 409          # consultas externas desativadas
        assert client.post("/api/ransomware/test").status_code == 409           # sem chave
        online(monkeypatch)
        monkeypatch.setattr(rl, "SESSION_FACTORY", Session)
        assert client.post("/api/ransomware/test").json()["ok"] is True
        assert client.get("/api/ransomware/groups").json()["count"] == 2
        assert client.get("/api/ransomware/group/nome%2F..%2Fx").status_code in (404, 422)
        assert client.get("/api/ransomware/group/grupoexemplo").json()["group"]["techniques"] == ["T1486", "T1490"]
        assert client.get("/api/ransomware/victims/recent", params={"countries": "BR"}).json()["count"] == 1
        assert client.get("/api/ransomware/victims/search", params={"q": "ab"}).status_code == 422
        assert client.get("/api/ransomware/iocs/grupoexemplo").json()["count"] == 3
        r = client.post("/api/ransomware/import/grupoexemplo", json={"iocs": True, "victims": True})
        assert r.status_code == 200 and r.json()["imported"]["victims"] == 2
        monkeypatch.setattr(rl, "SESSION_FACTORY", lambda: Session({"/groups": Resp({}, 429, {"Retry-After": "42"})}))
        rl.reset_limits()
        r = client.get("/api/ransomware/groups")
        assert r.status_code == 429 and r.headers.get("retry-after") == "42" and r.json()["retry_after"] == 42


def test_ransomware_key_in_vault_allowlist():
    from cti import vault
    assert "RANSOMWARE_LIVE_API_KEY" in vault.ALLOWED_SECRETS
