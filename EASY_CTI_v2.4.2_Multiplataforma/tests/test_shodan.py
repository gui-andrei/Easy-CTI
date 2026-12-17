"""Shodan REST API paga (v2.3.0) — TESTES COM HTTP SIMULADO (nenhuma chamada real ao api.shodan.io).

Cobre: chave nunca em logs/erros, /api-info, parser tolerante de /shodan/host, busca com paginação e confirmação de créditos,
401/402/403/429, alternativa InternetDB sem chave, escopo para /dns/domain e alertas, ausência de /shodan/scan, deduplicação
com naabu/nuclei no fluxo ativo, códigos HTTP da API e contrato do dashboard."""
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

from cti import active_findings as af, shodan_api as sh, spiderfoot as sf
from cti.api import app
from cti.integrations import connectors

KEY = "CHAVE-SHODAN-SIMULADA-0123456789"
ROOT = Path(__file__).resolve().parents[1]
DASHBOARD = ROOT / "docs" / "CTI_v2.4.2_Dashboard_Completo.html"
HOST = {"ip_str": "203.0.113.10", "org": "Provedor Exemplo", "isp": "ISP Exemplo", "asn": "AS64500", "hostnames": ["www.exemplo-marca.com"],
        "country_name": "Brasil", "last_update": "2026-12-14T10:00:00", "ports": [443, 3389], "vulns": ["CVE-2021-41773"],
        "data": [{"port": 443, "transport": "tcp", "product": "Apache httpd", "version": "2.4.49", "cpe23": ["cpe:2.3:a:apache:http_server:2.4.49"],
                  "http": {"title": "Exemplo", "server": "Apache/2.4.49"}, "vulns": {"CVE-2021-41773": {"cvss": 7.5}},
                  "ssl": {"cert": {"subject": {"CN": "www.exemplo-marca.com"}, "issuer": {"CN": "CA Exemplo"}, "expires": "20270101000000Z"}},
                  "timestamp": "2026-12-14T10:00:00", "_shodan": {"module": "https"}},
                 {"port": 3389, "transport": "tcp", "timestamp": "2026-12-13T10:00:00"},
                 "lixo-nao-dict"]}


class Resp:
    def __init__(self, status=200, body=None):
        self.status_code = status
        self._raw = json.dumps(body if body is not None else {}).encode()

    def iter_content(self, _n):
        yield self._raw


class FakeShodan:
    def __init__(self):
        self.calls = []
        self.override = {}

    def request(self, method, url, params=None, json=None, **kw):
        path = urlsplit(url).path
        self.calls.append({"method": method, "path": path, "params": dict(params or {}), "json": json})
        assert not path.startswith("/shodan/scan"), "o CTI nunca deve chamar /shodan/scan"
        if path in self.override:
            return self.override[path]
        if path == "/api-info":
            return Resp(body={"plan": "dev", "query_credits": 100, "scan_credits": 100, "monitored_ips": 16, "unlocked": True})
        if path.startswith("/shodan/host/count"):
            return Resp(body={"total": 42, "facets": {"port": [{"value": 443, "count": 30}]}})
        if path.startswith("/shodan/host/search"):
            return Resp(body={"total": 42, "matches": [{"ip_str": "203.0.113.10", "port": 443, "product": "nginx", "vulns": ["CVE-2021-23017"]}]})
        if path.startswith("/shodan/host/"):
            return Resp(body=HOST) if path.endswith("203.0.113.10") else Resp(404, {"error": "No information available for that IP."})
        if path.startswith("/dns/domain/"):
            return Resp(body={"domain": "exemplo-marca.com", "subdomains": ["www", "vpn", "Malformado!"],
                              "data": [{"subdomain": "www", "type": "A", "value": "203.0.113.10"},
                                       {"subdomain": "vpn", "type": "A", "value": "203.0.113.11"}]})
        if path == "/dns/resolve":
            return Resp(body={"www.exemplo-marca.com": "203.0.113.10"})
        if path == "/dns/reverse":
            return Resp(body={"203.0.113.10": ["www.exemplo-marca.com"]})
        if path == "/shodan/alert/info":
            return Resp(body=[{"id": "ABC123", "name": "CTI", "filters": {"ip": ["203.0.113.0/24"]}, "triggers": {"vulnerable": {}}}])
        if path == "/shodan/alert" and method == "POST":
            return Resp(body={"id": "NEW456", "name": json["name"], "filters": json["filters"]})
        if path.startswith("/shodan/alert/") and method == "DELETE":
            return Resp(body={})
        if path == "/shodan/alert/triggers":
            return Resp(body=[{"name": "vulnerable", "description": "Serviço vulnerável", "rule": "vulns:*"}])
        return Resp(404, {"error": "não simulado"})


@pytest.fixture
def fake(monkeypatch):
    f = FakeShodan()
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    monkeypatch.setattr(sh, "SESSION_FACTORY", lambda: f)
    monkeypatch.setattr(sh, "_key", lambda: KEY)
    monkeypatch.setattr(sh, "_sleep", lambda s: None)
    return f


def _scope(target="exemplo-marca.com", valid="2099-12-31"):
    sf.add_scope(target, responsible="Responsável Exemplo", reference="AUT-1", valid_until=valid)


def test_api_info_and_host_parsing_tolerant(fake):
    info = sh.test_connection()
    assert info["plan"] == "dev" and info["query_credits"] == 100 and info["monitored_ips"] == 16
    h = sh.host("203.0.113.10")
    assert h["org"] == "Provedor Exemplo" and h["asn"] == "AS64500" and h["ports"] == [443, 3389]
    s443 = next(s for s in h["services"] if s["port"] == 443)
    assert s443["product"] == "Apache httpd" and s443["http_server"] == "Apache/2.4.49" and s443["ssl"]["issuer_cn"] == "CA Exemplo"
    assert s443["vulns"] == ["CVE-2021-41773"] and h["vulns"] == ["CVE-2021-41773"] and len(h["services"]) == 2
    with pytest.raises(sh.NotFound):
        sh.host("198.51.100.99")
    assert all(c["params"]["key"] == KEY for c in fake.calls)  # chave só como parâmetro `key`
    sh.host("203.0.113.10", history=True)
    assert fake.calls[-1]["params"]["history"] == "true"
    with pytest.raises(ValueError):
        sh.host("não-é-ip")


def test_errors_are_mapped_and_never_leak_the_key(fake):
    for code, cls, word in ((401, sh.InvalidKey, "inválida"), (402, sh.NoCredits, "créditos"), (403, sh.PlanForbidden, "plano"),
                            (429, sh.RateLimited, "Limite")):
        fake.override["/api-info"] = Resp(code, {"error": f"erro com {KEY} e https://api.shodan.io/api-info?key={KEY}"})
        with pytest.raises(cls) as exc:
            sh.api_info()
        assert word in str(exc.value) and KEY not in str(exc.value)
    assert sh.redact(f"https://api.shodan.io/x?key={KEY}&q=1") == "https://api.shodan.io/x?key=***&q=1"
    assert KEY not in json.dumps(sh.status())
    with TestClient(app) as client:
        r = client.post("/api/shodan/test")
        assert r.status_code == 429 and KEY not in r.text


def test_search_credits_confirmation_and_daily_guard(fake):
    assert sh.search_cost("apache", 1) == 0 and sh.search_cost("port:443", 1) == 1 and sh.search_cost("apache", 2) == 1
    assert sh.count("port:443")["total"] == 42 and sh.usage_today()["query_credits"] == 0  # contagem não consome créditos
    first = sh.search("apache")
    assert first["credits"] == 0 and first["matches"][0]["vulns"] == ["CVE-2021-23017"]
    with pytest.raises(sh.ConfirmRequired):
        sh.search("apache", page=2)
    assert sh.search("apache", page=2, confirm=True)["credits"] == 1 and sh.usage_today()["query_credits"] == 1
    sh.save_settings({"max_query_credits_per_day": 1})
    with pytest.raises(sh.CreditGuard):
        sh.search("port:443")
    assert not any(c["path"] == "/shodan/host/search" and c["params"].get("query") == "port:443" for c in fake.calls)


def test_internetdb_fallback_without_key_and_connector(fake, monkeypatch):
    from cti.normalization import normalize
    ioc = normalize("203.0.113.10")
    assert connectors.ShodanInternetDB().ready(ioc).status == "not_applicable"  # API em uso
    out = connectors.ShodanAPI().safe_lookup(ioc)
    assert out["status"] == "ok" and out["data"]["vulns"] == ["CVE-2021-41773"]
    monkeypatch.setattr(sh, "_key", lambda: "")
    assert connectors.ShodanInternetDB().ready(ioc) is None  # sem chave: InternetDB gratuito
    assert connectors.ShodanAPI().safe_lookup(ioc)["status"] == "not_configured"
    assert sh.status()["mode"] == "internetdb"
    monkeypatch.setattr(sh, "_key", lambda: KEY)
    sh.save_settings({"use_api": False})
    assert connectors.ShodanAPI().safe_lookup(ioc)["status"] == "disabled" and connectors.ShodanInternetDB().ready(ioc) is None


def test_risk_and_graph_treat_shodan_vulns_as_indexed(fake):
    from cti.investigation import investigate
    from cti.knowledge import graph
    res = investigate("203.0.113.10")
    assert any("Shodan (API)" in r and "validar no ativo" in r for r in res["risk"]["reasons"])
    oid = res["knowledge"]["observable_id"]
    nb = graph.neighbors(oid)
    names = {graph.get_object(e["target"])["name"] for e in nb["edges"]}
    assert "CVE-2021-41773" in names and any(n.startswith("Apache httpd") for n in names), names
    vul = next(e for e in nb["edges"] if graph.get_object(e["target"])["name"] == "CVE-2021-41773")
    assert vul["confidence"] <= 30 and "Shodan" in graph.provenance(vul["id"])["sources"][0]["report"]


def test_scope_enforced_for_dns_domain_and_alerts(fake):
    with pytest.raises(sh.OutOfScope):
        sh.dns_domain("exemplo-marca.com")
    _scope()
    with pytest.raises(sh.ConfirmRequired):
        sh.dns_domain("exemplo-marca.com", confirm=False)
    d = sh.dns_domain("exemplo-marca.com")
    assert d["subdomains"] == ["vpn.exemplo-marca.com", "www.exemplo-marca.com"] and d["credits"] == 1
    assert {r["host"] for r in d["records"]} == {"www.exemplo-marca.com", "vpn.exemplo-marca.com"}
    assert sh.usage_today()["query_credits"] == 1
    with pytest.raises(sh.OutOfScope):
        sh.create_alert("x", ["198.51.100.0/24"])
    _scope("203.0.113.0/24")
    a = sh.create_alert("CTI", ["203.0.113.0/25", "203.0.113.10"], actor="ana")
    assert a["ips"] == ["203.0.113.0/25", "203.0.113.10"] and fake.calls[-1]["json"]["filters"]["ip"] == a["ips"]
    _scope("old.exemplo.org")
    sf._run(lambda c: c.execute("UPDATE spiderfoot_scope SET valid_until='2020-01-01' WHERE domain='old.exemplo.org'"))
    with pytest.raises(sh.OutOfScope):
        sh.dns_domain("old.exemplo.org")
    assert {"shodan: criar alerta"} <= {e["action"] for e in sf.list_audit()}
    assert all(KEY not in json.dumps(e) for e in sf.list_audit())
    with pytest.raises(PermissionError):
        sh._request("POST", "/shodan/scan", json_body={"ips": "203.0.113.10"})
    assert not any(c["path"].startswith("/shodan/scan") for c in fake.calls)


def test_pipeline_shodan_stage_dedupes_with_naabu_and_flags_crosscheck():
    hosts = {"203.0.113.10": sh.parse_host(HOST)}
    ip_hosts = {"203.0.113.10": ["www.exemplo-marca.com"]}
    _scope()
    shf = af.from_shodan(hosts, ip_hosts, "exemplo-marca.com")
    naabu = af.from_naabu([{"host": "www.exemplo-marca.com", "port": 443, "ip": "203.0.113.10"}], "exemplo-marca.com")
    merged = {f["id"]: f for f in af.enrich(shf + naabu, kev={}, active_checked=True)}
    p443 = next(f for f in merged.values() if f["kind"] == "porta" and f["port"] == 443)
    p3389 = next(f for f in merged.values() if f["kind"] == "porta" and f["port"] == 3389)
    assert p443["evidence"] == "naabu" and p443["sources"] == ["naabu", "shodan"] and p443["shodan_crosscheck"].startswith("confirmado")
    assert p3389["evidence"] == "shodan" and p3389["shodan_crosscheck"] == af.SHODAN_CROSS["only"]
    assert p3389["evidence_label"] == af.SHODAN_CROSS["only"]
    cve = next(f for f in merged.values() if f.get("cve") == "CVE-2021-41773")
    assert cve["evidence"] == "shodan" and cve["evidence_label"] == af.SHODAN_CROSS["only"], cve
    assert len([f for f in merged.values() if f["kind"] == "porta" and f["port"] == 443]) == 1
    # mesmo IP com outro nome: a porta observada pelo naabu em www confirma o achado do Shodan no domínio raiz
    two = af.from_shodan(hosts, {"203.0.113.10": ["www.exemplo-marca.com", "exemplo-marca.com"]}, "exemplo-marca.com")
    m2 = af.enrich(two + naabu, kev={}, active_checked=True)
    root443 = next(f for f in m2 if f["kind"] == "porta" and f["port"] == 443 and f["asset"] == "exemplo-marca.com")
    assert root443["sources"] == ["shodan"] and root443["shodan_crosscheck"] == af.SHODAN_CROSS["both"]
    svc443 = next(f for f in m2 if f["kind"] == "servico" and f["port"] == 443 and f["asset"] == "exemplo-marca.com")
    assert svc443["shodan_crosscheck"] == af.SHODAN_CROSS["port"]
    assert next(f for f in m2 if f["kind"] == "porta" and f["port"] == 3389)["shodan_crosscheck"] == af.SHODAN_CROSS["only"]
    # CVE indexada pelo Shodan + inferida do banner continua "validar no ativo"; só o nuclei confirma
    ban = af._finding("exemplo-marca.com", "www.exemplo-marca.com", 443, "vulnerabilidade", "CVE-2021-41773", "x", "banner", cve="CVE-2021-41773")
    v = next(f for f in af.enrich(shf + [ban], kev={}, active_checked=True) if f.get("cve") == "CVE-2021-41773")
    assert v["shodan_crosscheck"] == af.SHODAN_CROSS["vuln_banner"] and "validar" in v["shodan_crosscheck"]
    nuc = af._finding("exemplo-marca.com", "www.exemplo-marca.com", 443, "vulnerabilidade", "CVE-2021-41773", "x", "nuclei", cve="CVE-2021-41773")
    v = next(f for f in af.enrich(shf + [ban, nuc], kev={}, active_checked=True) if f.get("cve") == "CVE-2021-41773")
    assert v["evidence"] == "nuclei" and v["shodan_crosscheck"] == af.SHODAN_CROSS["vuln_nuclei"]
    out_scope = af.from_shodan({"198.51.100.5": sh.parse_host({**HOST, "ip_str": "198.51.100.5"})}, {"198.51.100.5": ["fora.example.net"]},
                               "exemplo-marca.com")
    assert out_scope == []


def test_shodan_api_status_codes(fake, monkeypatch):
    with TestClient(app) as client:
        assert client.get("/api/shodan/status").json()["mode"] == "api"
        assert client.post("/api/shodan/test").json()["plan"] == "dev"
        assert client.get("/api/shodan/host/203.0.113.10").status_code == 200
        assert client.get("/api/shodan/host/198.51.100.99").status_code == 404
        assert client.get("/api/shodan/host/abc").status_code == 422
        assert client.get("/api/shodan/count", params={"query": "port:443"}).json()["total"] == 42
        assert client.post("/api/shodan/search", json={"query": "apache", "page": 2}).status_code == 409
        assert client.post("/api/shodan/search", json={"query": "apache", "page": 2, "confirm": True}).status_code == 200
        assert client.post("/api/shodan/dns/domain", json={"domain": "exemplo-marca.com", "confirm": True}).status_code == 403
        _scope()
        assert client.post("/api/shodan/dns/domain", json={"domain": "exemplo-marca.com", "confirm": True}).status_code == 200
        assert client.get("/api/shodan/dns/resolve", params={"hostnames": "www.exemplo-marca.com"}).status_code == 200
        assert client.get("/api/shodan/dns/reverse", params={"ips": "203.0.113.10"}).status_code == 200
        assert client.get("/api/shodan/alerts").json()["alerts"][0]["id"] == "ABC123"
        assert client.get("/api/shodan/alerts/triggers").status_code == 200
        assert client.post("/api/shodan/alerts", json={"ips": ["198.51.100.0/24"]}).status_code == 403
        assert client.delete("/api/shodan/alerts/ABC123").status_code == 200
        r = client.post("/api/shodan/settings", json={"use_api": False, "max_query_credits_per_day": 5})
        assert r.status_code == 200 and r.json()["use_api"] is False
        assert client.get("/api/shodan/status").json()["mode"] == "internetdb"
        monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "false")
        sh.save_settings({"use_api": True})
        assert client.post("/api/shodan/test").status_code == 409


def test_dashboard_shodan_routes_and_buttons():
    html = DASHBOARD.read_text(encoding="utf-8")
    assert re.search(r"const SHODAN=\{(.*?)\};", html)  # rotas × API conferidas em test_html_dashboard (tabela SHODAN)
    for bid in ("shCard", "shTest", "shUseApi", "shMaxCredits", "shSaveSettings", "shQuery", "shCount", "shSearch", "shPage",
                "shDnsDomain", "shDnsGo", "shAlertIps", "shAlertCreate", "shAlertsLoad", "shResult"):
        assert f'id="{bid}"' in html, bid
    assert "Shodan (API)" in html and "/api/shodan/scan" not in html
