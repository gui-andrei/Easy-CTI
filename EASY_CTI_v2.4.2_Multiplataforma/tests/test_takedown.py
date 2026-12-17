"""Takedown: casos, contatos de abuso (RDAP), templates de e-mail e acompanhamento (v1.7.0)."""
import json
import pytest
import requests
from cti import takedown as td

RDAP_DOMAIN = {"name": "EMPRESAEXEMPLO-LOGIN.COM", "events": [{"eventAction": "registration", "eventDate": "2026-12-04T10:00:00Z"}],
               "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Registrador Exemplo LLC"]]],
                             "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@registrar.example"]]]}]}]}
RDAP_IP = {"name": "HOSTING-NET", "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Hospedagem Exemplo"]]]},
                                                {"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@host.example"]]]}]}


class Resp:
    def __init__(self, body, status=200):
        self.body, self.status_code = json.dumps(body).encode(), status
    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(response=self)
    def iter_content(self, n):
        yield self.body


class Session:
    def __init__(self):
        self.urls = []
    def get(self, url, **kw):
        self.urls.append(url)
        if "rdap.org/domain/" in url: return Resp(RDAP_DOMAIN)
        if "rdap.org/ip/" in url: return Resp(RDAP_IP)
        raise AssertionError(url)


def resolver_up(host, port):
    return [(2, 1, 6, "", ("203.0.113.10", 0))]


def resolver_down(host, port):
    raise OSError("NXDOMAIN")


def test_default_templates_and_variables():
    names = [t["name"] for t in td.list_templates()]
    # v2.3.0: 3 templates de e-mail + o template de formulário da Meta (denúncia de marca)
    assert len(names) == 4 and any("(EN)" in n for n in names) and td.META_TEMPLATE in names
    with pytest.raises(ValueError):
        td.save_template("Ruim", "Assunto {alvo}", "Corpo com {variavel_inexistente} aqui")
    with pytest.raises(ValueError):
        td.save_template("Ruim2", "Assunto", "Corpo com {alvo.__class__} aqui")
    t = td.save_template("Meu template", "Remoção {alvo}", "Olá, a {empresa} pede a remoção de {alvo}.", "pt", "site")
    assert t["id"] and any(x["name"] == "Meu template" for x in td.list_templates())
    td.save_template("Meu template editado", "Remoção {alvo}", "Texto novo para {alvo} da {empresa}.", "pt", "site", t["id"])
    assert any(x["name"] == "Meu template editado" for x in td.list_templates())
    assert td.delete_template(t["id"]) == {"removed": True}


def test_settings():
    with pytest.raises(ValueError):
        td.save_settings({"email_contato": "invalido"})
    s = td.save_settings({"empresa": "Empresa Exemplo", "remetente": "Analista", "email_contato": "seg@exemplo.com"})
    assert s["empresa"] == "Empresa Exemplo" and s["cargo"]


def test_site_case_with_rdap_contacts_and_email(monkeypatch):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    td.save_settings({"empresa": "Empresa Exemplo", "site_oficial": "https://www.exemplo.com.br", "remetente": "Analista",
                      "email_contato": "seg@exemplo.com"})
    s = Session()
    case = td.create_case("Exemplomarca", "https://empresaexemplo-login.com/entrar", "site", "", "alto",
                          ["Página pede login e senha"], session=s, resolver=resolver_up)
    ct = case["contacts"]
    assert ct["domain"] == "empresaexemplo-login.com" and ct["registrar"] == "Registrador Exemplo LLC"
    assert ct["hosting"] == ["Hospedagem Exemplo"] and set(ct["abuse_emails"]) == {"abuse@registrar.example", "abuse@host.example"}
    assert ct["online"] and ct["registered_at"].startswith("2026-12-04")
    assert any(c.get("email") == "abuse@host.example" for c in case["channels"])
    assert any("safebrowsing" in c["url"] for c in case["channels"])
    tpl = next(t for t in td.list_templates() if t["name"].startswith("Phishing") and t["lang"] == "pt")
    mail = td.render_email(case["id"], tpl["id"])
    assert "hxxps://empresaexemplo-login[.]com/entrar" in mail["body"], "alvo deve ir desarmado no e-mail"
    assert "Registrador Exemplo LLC" in mail["body"] and "Empresa Exemplo" in mail["subject"] + mail["body"]
    assert "- Página pede login e senha" in mail["body"] and f"nº {case['id']}" in mail["body"]
    assert mail["to"] == ["abuse@registrar.example", "abuse@host.example"] and mail["mailto"].startswith("mailto:abuse@")


def test_duplicate_open_case_reused_and_status_flow(monkeypatch):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    a = td.create_case("Exemplomarca", "https://instagram.com/exemplomarca.promo", "profile", "Instagram", session=Session())
    b = td.create_case("Exemplomarca", "https://instagram.com/exemplomarca.promo", "profile", "Instagram", session=Session())
    assert a["id"] == b["id"] and a["contacts"] == {}
    assert any("instagram" in c["url"] for c in a["channels"])
    with pytest.raises(ValueError):
        td.update_status(a["id"], "resolvido-sozinho")
    td.update_status(a["id"], "enviado", "protocolo 123")
    c = td.update_status(a["id"], "removido", "perfil fora do ar")
    assert c["status"] == "removido" and [e["action"] for e in c["events"]] == ["criado", "status: enviado", "status: removido"]
    assert td.list_cases("abertos") == [] and len(td.list_cases("removido")) == 1
    novo = td.create_case("Exemplomarca", "https://instagram.com/exemplomarca.promo", "profile", "Instagram", session=Session())
    assert novo["id"] != a["id"], "caso encerrado não impede reabrir um novo"


def test_recheck_and_validation(monkeypatch):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    case = td.create_case("Exemplomarca", "exemplomarca-pix.net", "site", session=Session(), resolver=resolver_up)
    assert td.recheck(case["id"], resolver=resolver_down)["online"] is False
    assert td.recheck(case["id"], resolver=resolver_up)["online"] is True
    prof = td.create_case("Exemplomarca", "@exemplomarca_fake", "profile", "TikTok", lookup=False)
    with pytest.raises(ValueError):
        td.recheck(prof["id"])
    with pytest.raises(ValueError):
        td.create_case("Exemplomarca", "x", "site")
    with pytest.raises(LookupError):
        td.get_case(9999)


def test_no_lookup_when_disabled():
    case = td.create_case("Exemplomarca", "exemplomarca-login.com", "site", session=Session(), resolver=resolver_up)
    assert case["contacts"] == {"errors": ["consultas externas desativadas"]}
    assert all(not c.get("email") for c in case["channels"])


# ============================================================================ v2.3.0 — denúncia de marca na Meta (formulário web)
META_BODY_LABELS = [
    "Your name (name and surname) : ", "Your organization : ",
    "Your relationship to the rights owner : I am authorized agent of the rights owner.", "Mailing address : ",
    "What is the country where the rights owner is based? : ", "rights_owner_country_routing : ", "Email address : ",
    "Phone number : ", "Name of the rights owner : ",
    "Please provide links (URLs) leading directly to the specific content you are reporting. : ",
    "What type of report do you want to submit? : ", "Where can we see an authorized example of your work? : ",
    "What is your trademark? : ", "Where is your trademark registered? : ",
    "What is your trademark registration number (if applicable)? : ",
    "If possible, please provide a link (URL) leading directly to your trademark registration. : ",
    "Provide additional information that relates to your report (optional) : "]


def _meta():
    return next(t for t in td.list_templates() if t["name"] == td.META_TEMPLATE)


def test_meta_template_text_and_variables():
    t = _meta()
    assert t["lang"] == "en" and t["kind"] == "social" and t["platform"] == "Facebook/Instagram"
    lines = t["body"].splitlines()
    assert len(lines) == 17 and all(line.startswith(label) for line, label in zip(lines, META_BODY_LABELS))
    assert "rights_owner_country_routing : {pais_titular}" in t["body"] and "\\" not in t["body"]
    for v in ("endereco", "pais_titular", "titular_direitos", "tipo_denuncia", "registro_marca_pais",
              "registro_marca_numero", "registro_marca_link", "alvo_url"):
        assert v in td.VARIABLES
    td.save_template("Formulário próprio", "Marca {marca}", "Link: {alvo_url} · {registro_marca_numero}", "en", "social")
    with pytest.raises(ValueError):
        td.save_template("Ruim3", "Marca", "Texto {registro_marca_inexistente} aqui")


def test_meta_settings_validation():
    s = td.get_settings()
    assert s["tipo_denuncia"] == "Trademark" and s["registro_marca_pais"] == "Brasil (INPI)"
    with pytest.raises(ValueError):
        td.save_settings({"registro_marca_link": "http://busca.inpi.gov.br/registro/123"})
    with pytest.raises(ValueError):
        td.save_settings({"registro_marca_link": "javascript:alert(1)"})
    s = td.save_settings({"registro_marca_link": "https://busca.inpi.gov.br/exemplo/123", "endereco": "Rua Exemplo, 100 — São Paulo/SP"})
    assert s["registro_marca_link"].startswith("https://") and s["endereco"].startswith("Rua Exemplo")


def test_meta_render_without_settings_leaves_values_empty():
    case = td.create_case("Exemplo Marca", "https://www.facebook.com/exemplomarca.promo", "profile", "Facebook",
                          evidence=["Usa o logotipo da marca"], lookup=False)
    out = td.render_email(case["id"], _meta()["id"])
    lines = out["body"].splitlines()
    assert lines[0] == "Your name (name and surname) : " and lines[3] == "Mailing address : "
    assert "None" not in out["body"] and "[seu nome]" not in out["body"]
    assert "What type of report do you want to submit? : Trademark" in out["body"]
    assert "Where is your trademark registered? : Brasil (INPI)" in out["body"]
    assert "content you are reporting. : https://www.facebook.com/exemplomarca.promo" in out["body"]
    assert out["delivery"] == "formulario_web" and out["web_form"]["url"] == td.META_IP_URL
    assert out["body"].endswith("(optional) : - Usa o logotipo da marca")


def test_meta_render_with_settings_and_alvo_url_vs_alvo():
    td.save_settings({"empresa": "Exemplo Marca Ltda", "remetente": "Maria Exemplo", "email_contato": "marca@exemplo.com.br",
                      "telefone": "+55 11 0000-0000", "endereco": "Av. Exemplo, 1000 — São Paulo/SP — Brasil",
                      "pais_titular": "Brazil", "titular_direitos": "Exemplo Marca Ltda", "site_oficial": "https://www.exemplo.com.br",
                      "registro_marca_numero": "900000000", "registro_marca_link": "https://busca.inpi.gov.br/exemplo/900000000"})
    case = td.create_case("Exemplo Marca", "https://exemplo-marca-promo.com/login", "site", lookup=False)
    meta = td.render_email(case["id"], _meta()["id"])
    assert "content you are reporting. : https://exemplo-marca-promo.com/login" in meta["body"], "alvo_url NÃO é desarmado"
    assert "What is the country where the rights owner is based? : Brazil\nrights_owner_country_routing : Brazil" in meta["body"]
    assert "Your organization : Exemplo Marca Ltda" in meta["body"] and "registration number (if applicable)? : 900000000" in meta["body"]
    phishing = next(t for t in td.list_templates() if t["name"].startswith("Phishing") and t["lang"] == "pt")
    mail = td.render_email(case["id"], phishing["id"])
    assert "hxxps://exemplo-marca-promo[.]com/login" in mail["body"] and mail["delivery"] == "email" and mail["web_form"] is None
    handle = td.create_case("Exemplo Marca", "@exemplomarca_falso", "profile", "Instagram", lookup=False)
    out = td.render_email(handle["id"], _meta()["id"])
    assert "content you are reporting. : \n" in out["body"] and out["warnings"], "alvo_url só aceita http(s)"
    tpl = td.save_template("Teste js", "x", "Link: {alvo_url}", "en", "social")
    bad = td.create_case("Exemplo Marca", "javascript:alert(1)//x.com", "other", lookup=False)
    assert td.render_email(bad["id"], tpl["id"])["body"] == "Link: "


def test_meta_template_migration_is_idempotent_and_preserves_user_edits(tmp_path, monkeypatch):
    import sqlite3
    path = tmp_path / "legado_td.db"
    with sqlite3.connect(path) as c:
        c.executescript("""CREATE TABLE td_templates (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, lang TEXT NOT NULL,
                           kind TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL, updated_at TEXT NOT NULL);
                           CREATE TABLE td_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);""")
        c.execute("INSERT INTO td_templates(name,lang,kind,subject,body,updated_at) VALUES ('Meu template antigo','pt','site','A {alvo}','Corpo antigo {alvo}','2025-01-01')")
        c.execute("INSERT INTO td_templates(name,lang,kind,subject,body,updated_at) VALUES (?,?,?,?,?,?)",
                  (td.META_TEMPLATE, "en", "site", "Editado", "Texto editado pelo usuário {alvo}", "2025-01-01"))
    monkeypatch.setenv("CTI_DB_PATH", str(path))
    first = {t["name"]: t for t in td.list_templates()}
    assert set(first) == {"Meu template antigo", td.META_TEMPLATE}, "não recria os padrões numa base já usada"
    assert first[td.META_TEMPLATE]["body"] == "Texto editado pelo usuário {alvo}", "edição do usuário preservada"
    td.delete_template(first[td.META_TEMPLATE]["id"])
    assert td.META_TEMPLATE not in {t["name"] for t in td.list_templates()}, "excluído pelo usuário não volta"
    path2 = tmp_path / "legado2.db"
    with sqlite3.connect(path2) as c:
        c.executescript("""CREATE TABLE td_templates (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, lang TEXT NOT NULL,
                           kind TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL, updated_at TEXT NOT NULL);""")
        c.execute("INSERT INTO td_templates(name,lang,kind,subject,body,updated_at) VALUES ('Antigo','pt','site','A','Corpo antigo aqui','x')")
    monkeypatch.setenv("CTI_DB_PATH", str(path2))
    names = [t["name"] for t in td.list_templates()]
    names2 = [t["name"] for t in td.list_templates()]
    assert names == names2 and names.count(td.META_TEMPLATE) == 1 and "Antigo" in names


def test_meta_api_and_dashboard_contract():
    from fastapi.testclient import TestClient
    from cti.api import app
    with TestClient(app) as client:
        r = client.get("/api/takedown/templates").json()
        assert "alvo_url" in r["variables"] and "social" in r["kinds"] and "registro_marca_link" in r["settings_keys"]
        assert client.post("/api/takedown/settings", json={"registro_marca_link": "ftp://x"}).status_code == 422
        case = client.post("/api/takedown/cases", json={"term": "Exemplo Marca", "target": "https://www.instagram.com/exemplo.falso",
                                                       "kind": "profile", "platform": "Instagram"}).json()
        meta = next(t for t in r["templates"] if t["name"] == td.META_TEMPLATE)
        out = client.get(f"/api/takedown/cases/{case['id']}/email", params={"template_id": meta["id"]}).json()
        assert out["web_form"]["url"] == "https://www.facebook.com/help/intellectual_property"
    from pathlib import Path
    html = (Path(__file__).resolve().parents[1] / "docs" / "CTI_v2.4.2_Dashboard_Completo.html").read_text(encoding="utf-8")
    for needle in ("Copiar texto", "Abrir formulário oficial da Meta", "tdSettingsSave", "{alvo_url}"):
        assert needle in html
