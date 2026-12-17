"""Takedown: pedidos de remoção de perfis falsos, páginas e sites de phishing que usam o nome.

O CTI **não derruba nada sozinho e não ataca ninguém**. Ele prepara e acompanha os pedidos:

* **Contatos de abuso**: registrador do domínio e provedor de hospedagem (RDAP público), com o
  e-mail de abuso de cada um; para redes sociais, o canal oficial de denúncia da plataforma.
* **Evidências**: URL, datas, sinais que geraram o alerta, IPs e registrador, em JSON.
* **E-mail pronto a partir de templates editáveis no dashboard** (com variáveis como
  {alvo}, {empresa}, {evidencias}), em português ou inglês; o envio é feito pelo analista no
  próprio Outlook (link mailto ou copiar e colar), nunca automaticamente.
* **Acompanhamento do caso**: status (novo, enviado, aguardando, removido, recusado), histórico
  de ações e verificação se o domínio ainda resolve.
"""
from __future__ import annotations

import json
import re
import socket
import string
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, urlparse

import requests

from . import news, social
from .config import settings
from .db import connection, utcnow

STATUSES = ["novo", "enviado", "aguardando resposta", "removido", "recusado", "reaberto"]
OPEN_STATUSES = {"novo", "enviado", "aguardando resposta", "reaberto"}
KINDS = {"site": "Site / domínio", "profile": "Perfil ou página em rede social", "post": "Publicação",
         "paste": "Paste / código público", "social": "Rede social — denúncia de marca (formulário web)", "other": "Outro"}

# Canais oficiais de denúncia (páginas de ajuda das plataformas e serviços anti-phishing).
PLATFORM_CHANNELS: dict[str, list[dict[str, str]]] = {
    "Instagram": [{"label": "Central de Ajuda do Instagram (denunciar perfil falso / marca)", "url": "https://help.instagram.com/"}],
    "Facebook": [{"label": "Central de Ajuda do Facebook (denunciar página / marca)", "url": "https://www.facebook.com/help/"}],
    "TikTok": [{"label": "Central de Ajuda do TikTok (denunciar conta)", "url": "https://support.tiktok.com/"}],
    "LinkedIn": [{"label": "Central de Ajuda do LinkedIn (denunciar perfil ou página falsa)", "url": "https://www.linkedin.com/help/linkedin"}],
    "X": [{"label": "Central de Ajuda do X (falsidade de identidade / marca)", "url": "https://help.x.com/"}],
    "YouTube": [{"label": "Ajuda do YouTube (denunciar canal / marca)", "url": "https://support.google.com/youtube/"}],
    "Reddit": [{"label": "Denúncias do Reddit", "url": "https://www.reddit.com/report"}],
    "GitHub": [{"label": "Suporte do GitHub (conteúdo sensível / marca)", "url": "https://support.github.com/"}],
    "Bluesky": [{"label": "Denunciar a conta pelo próprio app do Bluesky (menu ··· → Denunciar)", "url": "https://bsky.app/"}],
    "Mastodon": [{"label": "Denunciar ao administrador da instância (menu ··· → Denunciar)", "url": ""}],
    "Telegram": [{"label": "Telegram: abuse@telegram.org (e denúncia pelo próprio app)", "url": "mailto:abuse@telegram.org"}],
}
PHISHING_CHANNELS = [
    {"label": "Google Safe Browsing (marcar como phishing)", "url": "https://safebrowsing.google.com/safebrowsing/report_phish/"},
    {"label": "Microsoft (sites inseguros / SmartScreen)", "url": "https://www.microsoft.com/en-us/wdsi/support/report-unsafe-site"},
    {"label": "Netcraft (takedown gratuito de phishing)", "url": "https://report.netcraft.com/report"},
    {"label": "CERT.br (incidentes envolvendo o Brasil): cert@cert.br", "url": "mailto:cert@cert.br"},
    {"label": "APWG: reportphishing@apwg.org", "url": "mailto:reportphishing@apwg.org"},
]

VARIABLES = {
    "alvo": "URL, domínio ou perfil denunciado", "tipo": "tipo do alvo (site, perfil…)", "plataforma": "rede ou serviço",
    "empresa": "nome da empresa (Configurações do takedown)", "marca": "nome monitorado",
    "site_oficial": "site oficial da empresa", "remetente": "seu nome", "cargo": "seu cargo",
    "email_contato": "e-mail de contato", "telefone": "telefone de contato", "data": "data de hoje",
    "primeira_deteccao": "quando o CTI viu o alvo pela primeira vez", "evidencias": "lista de evidências do caso",
    "registrador": "registrador do domínio", "hospedagem": "provedor de hospedagem", "ips": "IPs do domínio",
    "caso": "número do caso",
    # v2.3.0 — formulários web de propriedade intelectual (ex.: Meta)
    "alvo_url": "URL do alvo SEM desarmar (somente http/https; para colar em formulário web, nunca em e-mail)",
    "endereco": "endereço postal do remetente/empresa", "pais_titular": "país do titular dos direitos",
    "titular_direitos": "nome do titular dos direitos (marca)", "tipo_denuncia": "tipo de denúncia (padrão: Trademark)",
    "registro_marca_pais": "país/órgão do registro da marca (padrão: Brasil (INPI))",
    "registro_marca_numero": "número do registro da marca", "registro_marca_link": "link HTTPS do registro da marca",
}
# {alvo} vai sempre DESARMADO (e-mail). {alvo_url} vai como URL real porque é colado no formulário oficial da plataforma.
META_TEMPLATE = "Facebook / Meta — Denúncia de marca (trademark)"
# Página oficial de propriedade intelectual da Central de Ajuda do Facebook; o formulário específico é escolhido lá.
META_IP_URL = "https://www.facebook.com/help/intellectual_property"
WEB_FORMS = {"Facebook": {"label": "Abrir formulário oficial da Meta (propriedade intelectual)", "url": META_IP_URL},
             "Instagram": {"label": "Abrir formulário oficial da Meta (propriedade intelectual)", "url": META_IP_URL}}

DEFAULT_TEMPLATES = [
    {"name": "Phishing — registrador e hospedagem (PT)", "lang": "pt", "kind": "site",
     "subject": "Denúncia de phishing / uso indevido de marca — {alvo}",
     "body": """Prezados,

Somos a equipe de Segurança da Informação da {empresa}. Identificamos o endereço abaixo usando indevidamente a nossa marca ({marca}), com indícios de phishing contra nossos clientes e colaboradores:

Alvo: {alvo}
Registrador: {registrador}
Hospedagem: {hospedagem}
IPs: {ips}
Primeira detecção: {primeira_deteccao}

Evidências:
{evidencias}

O site oficial da {empresa} é {site_oficial}. Não autorizamos o uso da nossa marca neste endereço.

Solicitamos a suspensão do domínio e/ou a remoção do conteúdo, conforme as políticas de uso aceitável de vocês. Ficamos à disposição para fornecer informações adicionais.

Atenciosamente,
{remetente}
{cargo} — {empresa}
{email_contato} · {telefone}
Caso CTI nº {caso} · {data}"""},
    {"name": "Phishing — registrar and hosting (EN)", "lang": "en", "kind": "site",
     "subject": "Phishing / brand abuse report — {alvo}",
     "body": """Hello,

We are the Information Security team of {empresa}. The address below is impersonating our brand ({marca}) and shows signs of phishing targeting our customers and employees:

Target: {alvo}
Registrar: {registrador}
Hosting: {hospedagem}
IPs: {ips}
First seen: {primeira_deteccao}

Evidence:
{evidencias}

Our official website is {site_oficial}. We have not authorized the use of our brand at this address.

We kindly request the suspension of the domain and/or removal of the content under your acceptable use policy. We are available to provide any additional information.

Best regards,
{remetente}
{cargo} — {empresa}
{email_contato} · {telefone}
CTI case #{caso} · {data}"""},
    {"name": "Perfil falso em rede social (PT)", "lang": "pt", "kind": "profile",
     "subject": "Denúncia de perfil falso usando a marca {marca} — {alvo}",
     "body": """Olá,

Sou {remetente}, {cargo} da {empresa}. O perfil abaixo está se passando pela nossa empresa, usando o nome e a marca {marca} sem autorização:

Perfil: {alvo}
Plataforma: {plataforma}
Primeira detecção: {primeira_deteccao}

Evidências:
{evidencias}

Os canais oficiais da {empresa} estão em {site_oficial}. Solicitamos a remoção do perfil por falsidade de identidade / violação de marca.

Atenciosamente,
{remetente} — {empresa}
{email_contato}
Caso CTI nº {caso} · {data}"""},
    {"name": META_TEMPLATE, "lang": "en", "kind": "social", "platform": "Facebook/Instagram",
     "subject": "Trademark report — {marca} — {alvo_url}",
     "body": """Your name (name and surname) : {remetente}
Your organization : {empresa}
Your relationship to the rights owner : I am authorized agent of the rights owner.
Mailing address : {endereco}
What is the country where the rights owner is based? : {pais_titular}
rights_owner_country_routing : {pais_titular}
Email address : {email_contato}
Phone number : {telefone}
Name of the rights owner : {titular_direitos}
Please provide links (URLs) leading directly to the specific content you are reporting. : {alvo_url}
What type of report do you want to submit? : {tipo_denuncia}
Where can we see an authorized example of your work? : {site_oficial}
What is your trademark? : {marca}
Where is your trademark registered? : {registro_marca_pais}
What is your trademark registration number (if applicable)? : {registro_marca_numero}
If possible, please provide a link (URL) leading directly to your trademark registration. : {registro_marca_link}
Provide additional information that relates to your report (optional) : {evidencias}"""},
]
BUILTIN_MARKER = "_builtin_meta_trademark_v230"


# ============================================================================ banco
SCHEMA = """
CREATE TABLE IF NOT EXISTS td_cases (
 id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, term TEXT NOT NULL,
 target TEXT NOT NULL, kind TEXT NOT NULL, platform TEXT NOT NULL, status TEXT NOT NULL, severity TEXT NOT NULL,
 data_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS td_events (
 id INTEGER PRIMARY KEY AUTOINCREMENT, case_id INTEGER NOT NULL, created_at TEXT NOT NULL, action TEXT NOT NULL,
 note TEXT NOT NULL, FOREIGN KEY(case_id) REFERENCES td_cases(id)
);
CREATE TABLE IF NOT EXISTS td_templates (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, lang TEXT NOT NULL, kind TEXT NOT NULL,
 subject TEXT NOT NULL, body TEXT NOT NULL, updated_at TEXT NOT NULL, platform TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS td_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""
SETTING_KEYS = {"empresa": "", "site_oficial": "", "remetente": "", "cargo": "Analista de Segurança da Informação",
                "email_contato": "", "telefone": "",
                # v2.3.0 — denúncia de marca em formulários web
                "endereco": "", "pais_titular": "", "titular_direitos": "", "tipo_denuncia": "Trademark",
                "registro_marca_pais": "Brasil (INPI)", "registro_marca_numero": "", "registro_marca_link": ""}
SETTING_LIMITS = {"endereco": 300, "registro_marca_link": 500}


def _run(fn):
    ctx = connection()
    conn = ctx.__enter__()
    try:
        conn.executescript(SCHEMA)
        _migrate(conn)
        return fn(conn)
    finally:
        ctx.__exit__(None, None, None)


def _migrate(conn) -> None:
    """Migração aditiva e idempotente: coluna ``platform`` (v2.3.0) e template embutido da Meta.

    O template da Meta é inserido uma única vez (marcador em td_settings). Nunca sobrescreve um template
    editado pelo usuário e não volta se o usuário o excluir depois."""
    cols = {r[1] for r in conn.execute("PRAGMA table_info(td_templates)")}
    if "platform" not in cols:
        conn.execute("ALTER TABLE td_templates ADD COLUMN platform TEXT NOT NULL DEFAULT ''")
    empty = not conn.execute("SELECT COUNT(*) FROM td_templates").fetchone()[0]
    done = conn.execute("SELECT 1 FROM td_settings WHERE key=?", (BUILTIN_MARKER,)).fetchone()
    for t in DEFAULT_TEMPLATES:
        if not (empty or (t["name"] == META_TEMPLATE and not done)):
            continue
        conn.execute("INSERT OR IGNORE INTO td_templates(name,lang,kind,subject,body,updated_at,platform) VALUES (?,?,?,?,?,?,?)",
                     (t["name"], t["lang"], t["kind"], t["subject"], t["body"], utcnow(), t.get("platform", "")))
    if not done:
        conn.execute("INSERT OR IGNORE INTO td_settings(key,value) VALUES (?,?)", (BUILTIN_MARKER, utcnow()))


def _clean(v: Any, size: int) -> str:
    v = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(v or "")).strip()
    return v[:size]


# ============================================================================ configurações do remetente
def get_settings() -> dict[str, str]:
    rows = _run(lambda c: {r["key"]: r["value"] for r in c.execute("SELECT key, value FROM td_settings")})
    return {k: rows.get(k, d) for k, d in SETTING_KEYS.items()}


def save_settings(values: dict[str, Any]) -> dict[str, str]:
    clean = {k: _clean(values.get(k), SETTING_LIMITS.get(k, 200)) for k in SETTING_KEYS if k in values}
    if clean.get("email_contato") and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", clean["email_contato"]):
        raise ValueError("E-mail de contato inválido.")
    link = clean.get("registro_marca_link")
    if link and not (link.lower().startswith("https://") and urlparse(link).hostname and not re.search(r"\s", link)):
        raise ValueError("O link do registro da marca precisa ser um endereço HTTPS válido.")
    def go(c):
        for k, v in clean.items():
            c.execute("INSERT INTO td_settings(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v))
    _run(go)
    return get_settings()


# ============================================================================ templates
def list_templates() -> list[dict]:
    return _run(lambda c: [dict(r) for r in c.execute("SELECT * FROM td_templates ORDER BY name")])


def _check_template(subject: str, body: str) -> None:
    for text in (subject, body):
        for _, field, spec, conv in string.Formatter().parse(text):
            if field is None:
                continue
            if field not in VARIABLES or spec or conv:
                raise ValueError(f"Variável desconhecida no template: {{{field}}}. Use apenas: "
                                 + ", ".join("{" + v + "}" for v in VARIABLES))


def save_template(name: str, subject: str, body: str, lang: str = "pt", kind: str = "site",
                  template_id: int | None = None, platform: str | None = None) -> dict:
    name, subject, body = _clean(name, 100), _clean(subject, 300), str(body or "")[:20000]
    platform = _clean(platform, 60) if platform is not None else None
    if len(name) < 3 or not subject or len(body.strip()) < 10:
        raise ValueError("Informe nome (3+ caracteres), assunto e corpo do e-mail.")
    if lang not in {"pt", "en", "es"} or kind not in KINDS:
        raise ValueError("Idioma ou tipo inválido.")
    _check_template(subject, body)
    def go(c):
        if template_id:
            n = c.execute("UPDATE td_templates SET name=?,lang=?,kind=?,subject=?,body=?,updated_at=? WHERE id=?",
                          (name, lang, kind, subject, body, utcnow(), int(template_id))).rowcount
            if not n:
                raise ValueError("Template não encontrado.")
            if platform is not None:
                c.execute("UPDATE td_templates SET platform=? WHERE id=?", (platform, int(template_id)))
            return int(template_id)
        if c.execute("SELECT COUNT(*) FROM td_templates").fetchone()[0] >= 50:
            raise ValueError("Limite de 50 templates.")
        try:
            return int(c.execute("INSERT INTO td_templates(name,lang,kind,subject,body,updated_at,platform) VALUES (?,?,?,?,?,?,?)",
                                 (name, lang, kind, subject, body, utcnow(), platform or "")).lastrowid)
        except Exception as exc:
            raise ValueError("Já existe um template com esse nome.") from exc
    tid = _run(go)
    return {"id": tid, "name": name}


def delete_template(template_id: int) -> dict:
    return {"removed": bool(_run(lambda c: c.execute("DELETE FROM td_templates WHERE id=?", (int(template_id),)).rowcount))}


# ============================================================================ contatos de abuso (RDAP)
def _host(target: str) -> str | None:
    t = target.strip()
    host = urlparse(t if "://" in t else "https://" + t).hostname or ""
    host = host.lower().strip(".")
    return host if re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", host) else None


def _registrable(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in {"com", "net", "org", "gov", "edu", "co", "art", "blog", "eco", "ind", "tec"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _vcard_email(entity: dict) -> str | None:
    for item in (entity.get("vcardArray") or [None, []])[1] or []:
        if isinstance(item, list) and item and item[0] == "email" and len(item) > 3:
            return str(item[3])
    return None


def _vcard_name(entity: dict) -> str | None:
    for item in (entity.get("vcardArray") or [None, []])[1] or []:
        if isinstance(item, list) and item and item[0] == "fn" and len(item) > 3:
            return str(item[3])
    return None


def _rdap_contacts(data: dict) -> tuple[str | None, list[str]]:
    """(nome da organização registradora/dona, e-mails de abuso) de uma resposta RDAP."""
    org, abuse = None, []
    def walk(entities, depth=0):
        nonlocal org
        for e in entities or []:
            roles = set(e.get("roles") or [])
            if roles & {"registrar", "registrant"} and not org:
                org = _vcard_name(e)
            if "abuse" in roles:
                mail = _vcard_email(e)
                if mail and mail not in abuse:
                    abuse.append(mail)
            if depth < 3:
                walk(e.get("entities"), depth + 1)
    walk(data.get("entities"))
    return org or data.get("name"), abuse


def lookup_contacts(target: str, session: requests.Session | None = None, resolver=socket.getaddrinfo) -> dict[str, Any]:
    """Registrador, hospedagem, IPs e e-mails de abuso de um domínio (RDAP público)."""
    host = _host(target)
    if not host:
        return {"domain": None, "ips": [], "registrar": None, "hosting": [], "abuse_emails": []}
    if not settings().external_lookups:
        raise PermissionError("Consultas externas desativadas. Defina CTI_EXTERNAL_LOOKUPS=true no .env e reinicie.")
    session = session or requests.Session()
    timeout = settings().request_timeout
    domain = _registrable(host)
    out: dict[str, Any] = {"domain": domain, "host": host, "ips": [], "registrar": None, "hosting": [], "abuse_emails": [],
                           "errors": []}
    try:
        data = social._json(session, f"https://rdap.org/domain/{quote(domain)}", timeout)
        out["registrar"], mails = _rdap_contacts(data or {})
        out["abuse_emails"] += mails
        events = {e.get("eventAction"): e.get("eventDate") for e in (data or {}).get("events", [])}
        out["registered_at"] = social._ts(events.get("registration"))
    except (requests.RequestException, ValueError) as exc:
        out["errors"].append(f"RDAP do domínio: {type(exc).__name__}")
    try:
        ips = sorted({a[4][0] for a in resolver(host, None)})[:4]
    except OSError:
        ips = []
    out["ips"] = ips
    out["online"] = bool(ips)
    for ip in ips[:2]:
        try:
            data = social._json(session, f"https://rdap.org/ip/{quote(ip)}", timeout)
            org, mails = _rdap_contacts(data or {})
            name = org or data.get("name")
            if name and name not in out["hosting"]:
                out["hosting"].append(name)
            out["abuse_emails"] += [m for m in mails if m not in out["abuse_emails"]]
        except (requests.RequestException, ValueError) as exc:
            out["errors"].append(f"RDAP do IP {ip}: {type(exc).__name__}")
    return out


# ============================================================================ casos
def _case_row(r) -> dict:
    d = dict(r)
    d.update(json.loads(d.pop("data_json")))
    return d


def create_case(term: str, target: str, kind: str = "site", platform: str = "", severity: str = "médio",
                evidence: list[str] | None = None, first_seen: str | None = None, source_id: str | None = None,
                lookup: bool = True, session: requests.Session | None = None, resolver=socket.getaddrinfo) -> dict:
    term = news.validate_term(term)
    target = _clean(target, 500)
    if len(target) < 3:
        raise ValueError("Informe a URL, o domínio ou o perfil a ser denunciado.")
    if kind not in KINDS:
        raise ValueError("Tipo inválido.")
    severity = severity if severity in {"alto", "médio", "baixo", "informativo"} else "médio"
    platform = _clean(platform, 80) or ("Site" if kind == "site" else "Outro")
    existing = _run(lambda c: c.execute("SELECT id FROM td_cases WHERE term=? AND target=? AND status IN "
                                        "('novo','enviado','aguardando resposta','reaberto')", (term, target)).fetchone())
    if existing:
        return get_case(existing[0])
    contacts = {}
    if kind == "site" and lookup:
        try:
            contacts = lookup_contacts(target, session, resolver)
        except PermissionError:
            contacts = {"errors": ["consultas externas desativadas"]}
    data = {"evidence": [_clean(e, 500) for e in (evidence or []) if e][:30], "first_seen": first_seen,
            "contacts": contacts, "source_id": source_id}
    now = utcnow()
    cid = _run(lambda c: int(c.execute(
        "INSERT INTO td_cases(created_at,updated_at,term,target,kind,platform,status,severity,data_json) VALUES (?,?,?,?,?,?,?,?,?)",
        (now, now, term, target, kind, platform, "novo", severity, json.dumps(data, ensure_ascii=False))).lastrowid))
    add_event(cid, "criado", f"Caso aberto para {target}")
    return get_case(cid)


def get_case(case_id: int) -> dict:
    def go(c):
        r = c.execute("SELECT * FROM td_cases WHERE id=?", (int(case_id),)).fetchone()
        if not r:
            raise LookupError("Caso não encontrado.")
        d = _case_row(r)
        d["events"] = [dict(e) for e in c.execute("SELECT created_at, action, note FROM td_events WHERE case_id=? ORDER BY id",
                                                   (int(case_id),))]
        return d
    case = _run(go)
    case["channels"] = channels_for(case)
    return case


def list_cases(status: str | None = None, term: str | None = None) -> list[dict]:
    sql, args = "SELECT * FROM td_cases WHERE 1=1", []
    if status == "abertos":
        sql += " AND status IN ('novo','enviado','aguardando resposta','reaberto')"
    elif status in STATUSES:
        sql += " AND status=?"; args.append(status)
    if term:
        sql += " AND term=?"; args.append(term)
    sql += " ORDER BY CASE status WHEN 'novo' THEN 0 WHEN 'reaberto' THEN 1 WHEN 'enviado' THEN 2 " \
           "WHEN 'aguardando resposta' THEN 3 ELSE 4 END, id DESC"
    rows = _run(lambda c: [_case_row(r) for r in c.execute(sql, args)])
    for r in rows:
        r.pop("contacts", None)
    return rows


def add_event(case_id: int, action: str, note: str = "") -> None:
    _run(lambda c: c.execute("INSERT INTO td_events(case_id,created_at,action,note) VALUES (?,?,?,?)",
                             (int(case_id), utcnow(), _clean(action, 60), _clean(note, 2000))))


def update_status(case_id: int, status: str, note: str = "") -> dict:
    if status not in STATUSES:
        raise ValueError("Status inválido.")
    get_case(case_id)
    _run(lambda c: c.execute("UPDATE td_cases SET status=?, updated_at=? WHERE id=?", (status, utcnow(), int(case_id))))
    add_event(case_id, f"status: {status}", note)
    return get_case(case_id)


def channels_for(case: dict) -> list[dict]:
    out = []
    if case["kind"] == "site":
        for m in (case.get("contacts") or {}).get("abuse_emails", []):
            out.append({"label": f"E-mail de abuso: {m}", "url": f"mailto:{m}", "email": m})
        out += PHISHING_CHANNELS
    else:
        out += PLATFORM_CHANNELS.get(case.get("platform", ""), [])
        if not out:
            out.append({"label": "Use o botão de denúncia da própria plataforma", "url": ""})
    return out


def recheck(case_id: int, resolver=socket.getaddrinfo) -> dict:
    """Verifica se o domínio do caso ainda resolve (sem acessar o site)."""
    case = get_case(case_id)
    host = _host(case["target"]) if case["kind"] == "site" else None
    if not host:
        raise ValueError("A verificação automática vale só para sites e domínios; confira o perfil manualmente.")
    try:
        ips = sorted({a[4][0] for a in resolver(host, None)})
    except OSError:
        ips = []
    note = f"domínio ainda resolve para {', '.join(ips[:4])}" if ips else "domínio não resolve mais (possivelmente removido)"
    add_event(case_id, "verificação", note)
    return {"online": bool(ips), "ips": ips, "note": note}


# ============================================================================ e-mail
def _url_or_empty(value: str) -> str:
    """URL real (sem desarmar) somente se for http/https válida; caso contrário, vazio."""
    v = str(value or "").strip()
    p = urlparse(v)
    if p.scheme.lower() in ("http", "https") and p.hostname and not re.search(r"\s", v):
        return v
    return ""


def web_form_for(tpl: dict, case: dict) -> dict | None:
    """Formulário oficial da plataforma para templates do tipo 'social' (o CTI nunca envia nada sozinho)."""
    if tpl.get("kind") != "social":
        return None
    plat = f"{tpl.get('platform') or ''} {case.get('platform') or ''}".lower()
    for name, form in WEB_FORMS.items():
        if name.lower() in plat or "meta" in plat or tpl.get("name") == META_TEMPLATE:
            return dict(form, platform=name if name.lower() in plat else "Facebook/Instagram")
    return {"label": "Use o formulário oficial de denúncia da plataforma", "url": ""}


def render_email(case_id: int, template_id: int) -> dict:
    case = get_case(case_id)
    tpl = next((t for t in list_templates() if t["id"] == int(template_id)), None)
    if not tpl:
        raise LookupError("Template não encontrado.")
    s = get_settings()
    form = tpl.get("kind") == "social"  # texto para colar em formulário web: vazio fica vazio (sem marcadores)
    ph = (lambda v, marker: v or ("" if form else marker))
    contacts = case.get("contacts") or {}
    values = {k: "" for k in VARIABLES}
    values.update({
        "alvo": _defang(case["target"]) if case["kind"] == "site" else case["target"],
        "alvo_url": _url_or_empty(case["target"]),
        "tipo": KINDS.get(case["kind"], case["kind"]), "plataforma": case["platform"], "marca": case["term"],
        "empresa": ph(s["empresa"], "[nome da empresa]"), "site_oficial": ph(s["site_oficial"], "[site oficial]"),
        "remetente": ph(s["remetente"], "[seu nome]"), "cargo": s["cargo"], "email_contato": ph(s["email_contato"], "[e-mail]"),
        "telefone": s["telefone"] or "", "data": datetime.now(timezone.utc).strftime("%d/%m/%Y"),
        "primeira_deteccao": str(case.get("first_seen") or case["created_at"])[:10],
        "evidencias": "\n".join(f"- {e}" for e in case.get("evidence") or []) or ("" if form else "- (adicione as evidências ao caso)"),
        "registrador": contacts.get("registrar") or "não identificado",
        "hospedagem": ", ".join(contacts.get("hosting") or []) or "não identificada",
        "ips": ", ".join(contacts.get("ips") or []) or "não resolvido", "caso": str(case["id"]),
        "endereco": s.get("endereco") or "", "pais_titular": s.get("pais_titular") or "",
        "titular_direitos": s.get("titular_direitos") or "", "tipo_denuncia": s.get("tipo_denuncia") or "Trademark",
        "registro_marca_pais": s.get("registro_marca_pais") or "", "registro_marca_numero": s.get("registro_marca_numero") or "",
        "registro_marca_link": s.get("registro_marca_link") or "",
    })
    values = {k: ("" if v is None else str(v)) for k, v in values.items()}
    subject = tpl["subject"].format(**values)
    body = tpl["body"].format(**values)
    to = [c["email"] for c in case["channels"] if c.get("email")]
    mailto = f"mailto:{','.join(to)}?subject={quote(subject)}&body={quote(body)}" if len(body) < 1800 else \
             f"mailto:{','.join(to)}?subject={quote(subject)}"
    warnings = []
    if "{alvo_url}" in tpl["body"] + tpl["subject"] and not values["alvo_url"]:
        warnings.append("O alvo do caso não é uma URL http/https: preencha o link do conteúdo diretamente no formulário.")
    out = {"to": to, "subject": subject, "body": body, "mailto": mailto, "template": tpl["name"],
           "delivery": "formulario_web" if form else "email", "web_form": web_form_for(tpl, case), "warnings": warnings}
    if form:
        out["note"] = ("Este texto é para colar no formulário oficial da plataforma (o CTI não envia nada). "
                       "{alvo_url} vai sem desarmar porque o formulário exige o link real.")
    return out


def _defang(value: str) -> str:
    """Desarma a URL para não virar link clicável no e-mail (hxxps://exemplo[.]com)."""
    v = re.sub(r"^http", "hxxp", value, flags=re.I)
    return re.sub(r"\.(?=[^./]+(/|$))", "[.]", v, count=1)
