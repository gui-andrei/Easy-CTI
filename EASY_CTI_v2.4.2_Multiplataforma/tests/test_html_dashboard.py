"""Contrato de integração do dashboard HTML com a API FastAPI."""
import re
from pathlib import Path

from fastapi.testclient import TestClient

from cti import api as api_module
from cti.api import app


ROOT = Path(__file__).resolve().parents[1]
DASHBOARD = ROOT / "docs" / "CTI_v2.4.2_Dashboard_Completo.html"


def test_dashboard_is_served_by_backend_and_is_integrated():
    with TestClient(app) as client:
        response = client.get("/dashboard")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    html = response.text
    assert "Dashboard HTML integrado ao backend FastAPI" in html
    assert "CTI v2.4.2" in html
    assert "fetch(" in html
    assert "dados demonstrativos" not in html.lower()
    assert "protótipo" not in html.lower()


def test_dashboard_contains_all_14_areas_and_real_api_contracts():
    html = DASHBOARD.read_text(encoding="utf-8")
    areas = {
        "overview", "ioc", "brand", "underground", "takedown", "alerts", "posture",
        "correlation", "ai", "kev", "mitre", "history", "integrations", "settings",
    }
    assert all(f'id="{area}"' in html for area in areas)
    endpoints = {
        "/health", "/api/stats", "/api/sources", "/api/ioc/analyze", "/api/news/terms",
        "/api/news/history", "/api/social/history", "/api/social/official", "/api/news/feeds",
        "/api/news/watchlist/run", "/api/underground/search", "/api/takedown/cases", "/api/alerts",
        "/api/internet", "/api/posture/scan", "/api/correlate", "/api/agent/chat", "/api/kev",
        "/api/correlate/upload", "/api/malwarebazaar/recent", "/api/malwarebazaar/search",
        "/api/mitre", "/api/investigations", "/api/admin/vault/status", "/api/admin/secrets/",
        "/api/spiderfoot/status", "/api/spiderfoot/scans", "/api/spiderfoot/lookalikes",
    }
    assert all(endpoint in html for endpoint in endpoints)
    assert "Array.isArray(sec)" in html  # /api/admin/secrets retorna uma lista, não um envelope.
    removed_integration = "Security" + "Scorecard"
    assert removed_integration not in html


def test_dashboard_has_unique_ids_and_no_hardcoded_secret_values():
    from html.parser import HTMLParser

    html = DASHBOARD.read_text(encoding="utf-8")
    ids = []

    class IdParser(HTMLParser):
        def handle_starttag(self, _tag, attrs):
            values = dict(attrs)
            if "id" in values:
                ids.append(values["id"])

    IdParser().feed(html)
    assert len(ids) == len(set(ids))
    assert "my-real-secret-value" not in html
    assert "API_KEY=" not in html


def test_kev_endpoint_normalizes_backend_feed(monkeypatch):
    monkeypatch.setattr(api_module, "_public_feed", lambda _url: {
        "catalogVersion": "2026.12.08", "dateReleased": "2026-12-08",
        "vulnerabilities": [{"cveID": "CVE-2026-12345", "vendorProject": "Vendor"}],
    })
    with TestClient(app) as client:
        response = client.get("/api/kev")
    assert response.status_code == 200
    assert response.json()["count"] == 1
    assert response.json()["vulnerabilities"][0]["cveID"] == "CVE-2026-12345"


def test_mitre_endpoint_normalizes_attack_patterns(monkeypatch):
    monkeypatch.setattr(api_module, "_public_feed", lambda _url: {"objects": [
        {"type": "attack-pattern", "name": "PowerShell", "external_references": [
            {"source_name": "mitre-attack", "external_id": "T1059.001"}],
         "kill_chain_phases": [{"phase_name": "execution"}], "x_mitre_platforms": ["Windows"]},
        {"type": "attack-pattern", "name": "Revoked", "revoked": True,
         "external_references": [{"source_name": "mitre-attack", "external_id": "T0000"}]},
    ]})
    with TestClient(app) as client:
        response = client.get("/api/mitre")
    assert response.status_code == 200
    body = response.json()
    assert body["count"] == 1
    assert body["techniques"][0] == {
        "id": "T1059.001", "name": "PowerShell", "tactics": ["Execution"],
        "platforms": ["Windows"], "subtechnique": True,
        "url": "https://attack.mitre.org/techniques/T1059/001/",
    }


def _brand_section(html: str) -> str:
    return re.search(r'<section class="page" id="brand">.*?</section>', html, re.S).group(0)


def test_dashboard_brand_buttons_reference_existing_endpoints():
    html = DASHBOARD.read_text(encoding="utf-8")
    table = re.search(r"const BRAND=\{(.*?)\};", html, re.S).group(1)
    pairs = re.findall(r"(\w+):'(GET|POST|DELETE|PUT) (/api/[^']+)'", table)
    routes = {(m, r.path) for r in app.routes for m in getattr(r, "methods", set()) or set()}
    missing = [(k, m, p) for k, m, p in pairs if (m, p) not in routes]
    assert len(pairs) == 14 and not missing, missing
    used = set(re.findall(r"brandCall\('(\w+)'", html))
    assert used == {k for k, _, _ in pairs}
    for button in ("brandMonitor", "brandRunAll", "bmOffAdd", "bmFeedAdd"):
        assert f'id="{button}"' in html and f"$('{button}').onclick" in html
    section = _brand_section(html)
    actions = set(re.findall(r'data-bma="(\w+)"', html))
    assert {"takedown", "official", "termDel", "officialDel", "feedDel", "clearFilters", "runAll"} <= actions
    for action in actions:
        assert f"a==='{action}'" in html
    assert "state.page==='brand'?bmExport()" in html  # "Exportar JSON" do topo exporta a aba aberta
    tabs = re.findall(r'class="tab[^"]*" data-tab="(\w+)"', section)
    assert tabs == ["brandMentions", "brandSf", "brandCfg"]
    assert re.findall(r'<option value="(\d+)"', re.search(r'<select id="brandDays".*?</select>', section, re.S).group(0)) == \
        ["1", "7", "15", "30", "90"]
    for label in ("Nome ou marca", "Período (dias)", "Nome", "Risco", "Busca"):
        assert f'<span class="label">{label}</span>' in section
    assert "Aguardando consulta" not in section and "brandSearch" not in html
    assert "Monitorar" in section and "Coletar todos" in section and "Domínios parecidos (SpiderFoot)" in section


def test_brand_endpoints_return_the_shapes_the_dashboard_reads():
    with TestClient(app) as client:
        assert client.post("/api/news/terms", json={"term": "exemplo-marca", "days": 7}).json() == {"term": "exemplo-marca"}
        terms = client.get("/api/news/terms").json()
        assert [t["term"] for t in terms["terms"]] == ["exemplo-marca"] and "google_news" in terms["sources"]
        assert {"term", "days", "last_run"} <= set(terms["terms"][0])
        # coleta com consultas externas desativadas: erro claro (409) que o dashboard mostra em toast
        r = client.post("/api/news/terms", json={"term": "exemplo-marca", "days": 7, "collect_now": True})
        assert r.status_code == 409
        assert client.get("/api/news/history").json() == {"articles": []}
        assert client.get("/api/social/history").json() == {"items": []}
        assert client.post("/api/social/official", json={"term": "exemplo-marca", "value": "@exemplomarca"}).status_code == 200
        assert client.get("/api/social/official").json()["official"][0]["value"] == "@exemplomarca"
        assert client.delete("/api/social/official", params={"term": "exemplo-marca", "value": "@exemplomarca"}).json() == {"removed": True}
        feed = "https://example.com/feed.xml"
        assert client.post("/api/news/feeds", json={"url": feed, "name": "Teste", "test": False}).status_code == 200
        assert client.get("/api/news/feeds").json()["feeds"][0]["url"] == feed
        assert client.delete("/api/news/feeds", params={"url": feed}).json() == {"removed": True}
        assert client.delete("/api/news/terms", params={"term": "exemplo-marca"}).json() == {"removed": True}
        assert client.get("/api/takedown/cases").json()["cases"] == []


# ============================================================================ v2.3.0
def _routes():
    return {(m, r.path) for r in app.routes for m in getattr(r, "methods", set()) or set()}


def _norm(path):
    return re.sub(r"\{[^}]+\}", "{x}", path)


def test_v230_dashboard_tables_reference_existing_routes():
    html = DASHBOARD.read_text(encoding="utf-8")
    routes = {(m, _norm(p)) for m, p in _routes()}
    for table_name, call in (("KG", "kgCall"), ("RW", "rwCall"), ("AUTH", "authCall"), ("TD", "tdCall"), ("ACT", "actCall"), ("YARA", "yaraCall"), ("SHODAN", "shCall")):
        body = re.search(r"const " + table_name + r"=\{(.*?)\};", html, re.S).group(1)
        pairs = re.findall(r"(\w+):'(GET|POST|DELETE|PUT) (/api/[^']+)'", body)
        missing = [(k, m, p) for k, m, p in pairs if (m, _norm(p)) not in routes]
        assert pairs and not missing, (table_name, missing)
        used = set(re.findall(call + r"\('(\w+)'", html))
        assert used == {k for k, _, _ in pairs}, (table_name, used ^ {k for k, _, _ in pairs})


def test_v230_fifteen_areas_buttons_and_auth_helpers():
    html = DASHBOARD.read_text(encoding="utf-8")
    pages = re.findall(r'<section class="page[^"]*" id="(\w+)"', html)
    assert "graph" in pages and len(pages) == 22  # 15 áreas + sub-áreas SpiderFoot, Feeds, Servidor TAXII, Fila de envio, Avistamentos, TLS e superfície e Notificações
    assert '<button data-page="graph">🕸️ Grafo de conhecimento</button>' in html
    for button in ("kgSearchBtn", "kgExportBtn", "kgClearBtn", "kgAttackImport", "kgMigrate", "mxBuild", "mxJson", "mxNav",
                   "rwTest", "rwTest2", "rwGroupsLoad", "rwVictimsLoad", "rwVictimSearch", "logoutBtn", "usrCreate", "pwChange",
                   "auditLoad", "tdSettingsSave", "tdCreate", "tdReload", "actStart", "actRunsLoad", "actAuditLoad",
                   "actToolsReload", "afLoad", "afDiff", "afInventory", "afExportJson", "afPlanCsv", "afPlanMd", "afSettingsSave"):
        assert f'id="{button}"' in html and f"$('{button}').onclick" in html, button
    for action in re.findall(r"data-kga=\"(\w+)\"", html):
        assert f"k==='{action}'" in html, action
    for action in set(re.findall(r"\['(\w+)','[^']+'\]\]\.filter\(a=>a\[0\]!=='import'", html)) | {"profile", "iocs", "import", "graph", "matrix"}:
        assert f"action==='{action}'" in html or action in ("graph", "matrix"), action
    assert "headers['X-CSRF-Token']=state.csrf" in html and "data.code==='auth_required'" in html
    assert "Ver no grafo" in html and "Ver técnicas na matriz" in html and "Vítimas recentes (BR/MX)" in html
    assert "Grupos de ransomware" in html and "alegação — não verificada" in html
    for action in set(re.findall(r'data-act="(\w+)"', html)):
        assert f"a==='{action}'" in html, action
    assert "Varrer domínio autorizado" in html and "Corrigir primeiro" in html and "candidata — validar no ativo" in html
    assert "Digite o nome exato do alvo" in html and "/api/active/plan?format=csv" in html
    assert "cdn" not in html.lower() and "<script src" not in html


def test_v230_login_page_is_self_contained():
    login = ROOT / "docs" / "CTI_v2.4.2_Login.html"
    page = login.read_text(encoding="utf-8")
    assert "Acesso restrito — uso autorizado" in page and "animação ilustrativa" in page
    assert "prefers-reduced-motion" in page and "/api/auth/login" in page and "/api/auth/bootstrap" in page
    assert "<script src" not in page and "http://" not in page and "kaspersky" not in page.lower()
    for label in ("Usuário", "Senha", "Entrar", "Criar administrador"):
        assert label in page
