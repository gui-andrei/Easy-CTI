"""Integração com uma instância EXTERNA do SpiderFoot 4.0 (OSINT, código aberto, licença MIT).

O CTI não embute nem instala o SpiderFoot: ele conversa, por HTTP, com uma instância que o
operador executa à parte (``python3 sf.py -l 127.0.0.1:5001`` ou Docker). Funções:

* teste de conexão (``/ping``), início (``/startscan``), estado (``/scanstatus``), parada
  (``/stopscan``), lista (``/scanlist``), resultados (``/scanexportjsonmulti`` com alternativa
  ``/scaneventresults``) e correlações (``/scancorrelations``), sempre com
  ``Accept: application/json``;
* perfis de varredura: **passivo** (padrão, só módulos que não tocam a infraestrutura do alvo)
  e **ativo** (varredura de portas, banners, spider…), bloqueado salvo quando
  ``CTI_SPIDERFOOT_ALLOW_ACTIVE=true`` **e** o alvo está no escopo autorizado **e** um
  administrador confirma na própria requisição;
* normalização dos eventos no modelo JSON da plataforma (id, source, timestamp, type, content,
  classification, evidence, confidence, metadata), com deduplicação e classificação
  ``confirmado`` / ``suspeito`` / ``não verificado`` — nenhuma presença isolada em uma única
  fonte é tratada como confirmação de malícia;
* importação: domínios parecidos → monitoramento de marca (lista de suspeitos, oficiais e
  takedown), ativos expostos → contexto da postura externa, IOCs → histórico de investigações.

Por padrão só são aceitas URLs http(s) para localhost ou redes privadas.
"""
from __future__ import annotations

import hashlib
import html
import ipaddress
import json
import os
import re
import socket
import time
from datetime import datetime, timezone
from typing import Any, Iterable
from urllib.parse import urlsplit

import requests

from . import __version__
from .config import settings
from .db import connection, save_investigation, utcnow

SOURCE = "spiderfoot"
PLATFORM_LABEL = "SpiderFoot (domínio parecido)"
SECRET_NAME = "SPIDERFOOT_CREDENTIALS"
MAX_BYTES = 25 * 1024 * 1024
MAX_EVENTS = 20000
SCAN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
MODULE_RE = re.compile(r"^sfp_[a-z0-9_]{2,60}$")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
RUNNING_STATUSES = {"CREATED", "STARTING", "STARTED", "RUNNING", "ABORT-REQUESTED", "INITIALIZING"}
CLASSIFICATIONS = ("confirmado", "suspeito", "não verificado")
_session_factory = requests.Session  # substituível nos testes de contrato simulados

# Módulos do perfil passivo: consultam índices públicos, resolvedores DNS e serviços de terceiros,
# nunca a infraestrutura do alvo diretamente (sem varredura de portas, spider ou força bruta).
PASSIVE_MODULES: dict[str, str] = {
    "sfp_dnsresolve": "Resolução DNS dos nomes descobertos (consulta resolvedores, não o alvo)",
    "sfp_dnsraw": "Registros DNS públicos (MX, TXT, SPF) do domínio",
    "sfp_crt": "Certificate Transparency (crt.sh)",
    "sfp_certspotter": "Certificate Transparency (Cert Spotter)",
    "sfp_whois": "WHOIS/RDAP de domínios e blocos de IP",
    "sfp_dnstwist": "Domínios parecidos (typosquatting) via dnstwist local — somente consultas DNS",
    "sfp_abusech": "Reputação abuse.ch (URLhaus, Feodo Tracker, SSLBL)",
    "sfp_threatminer": "Reputação e DNS passivo (ThreatMiner)",
    "sfp_alienvault": "Reputação AlienVault OTX (chave configurada no próprio SpiderFoot)",
    "sfp_virustotal": "Reputação VirusTotal (chave configurada no próprio SpiderFoot)",
    "sfp_urlscan": "Pesquisa histórica no URLScan.io (nada é submetido)",
    "sfp_phishtank": "Listas de phishing do PhishTank",
    "sfp_openphish": "Listas de phishing do OpenPhish",
    "sfp_haveibeenpwned": "Vazamentos de e-mails (Have I Been Pwned; chave paga no SpiderFoot)",
    "sfp_accounts": "Contas com o nome em sites públicos (consulta os sites, não o alvo)",
    "sfp_email": "Extração de e-mails dos dados já coletados",
}
# Módulos que interagem diretamente com o alvo: só no perfil ativo, com todas as travas (escopo com autorização
# válida, administrador, confirmação e nome do alvo digitado). Nomes conforme o SpiderFoot 4.0 — conferir com
# `python3 sf.py -M` na instalação real (pendente de validação; ver docs/SPIDERFOOT.md).
ACTIVE_DEFAULT_MODULES: dict[str, str] = {
    "sfp_portscan_tcp": "Varredura de portas TCP comuns e coleta de banners (ATIVO)",
    "sfp_sslcert": "Leitura do certificado TLS direto nos hosts (ATIVO)",
    "sfp_spider": "Rastreamento do site do alvo, profundidade limitada nas opções do SpiderFoot (ATIVO)",
    "sfp_webserver": "Banners de servidor web a partir do spider (ATIVO)",
    "sfp_webframework": "Identificação de frameworks web (ATIVO)",
}
ACTIVE_OPTIONAL_MODULES: dict[str, str] = {
    "sfp_dnsbrute": "Força bruta de subdomínios (ATIVO, somente se escolhido)",
    "sfp_dnscommonsrv": "Força bruta de registros SRV comuns (ATIVO, somente se escolhido)",
    "sfp_dnszonexfer": "Tentativa de transferência de zona DNS (ATIVO, somente se escolhido)",
    "sfp_tool_nmap": "nmap instalado no host do SpiderFoot (ATIVO, somente se escolhido)",
    "sfp_tool_whatweb": "WhatWeb instalado no host do SpiderFoot (ATIVO, somente se escolhido)",
    "sfp_tool_nuclei": "nuclei via SpiderFoot (opcional; o CTI prefere executar o nuclei diretamente)",
}
ACTIVE_MODULES: dict[str, str] = {**ACTIVE_DEFAULT_MODULES, **ACTIVE_OPTIONAL_MODULES}
PROFILES: dict[str, dict[str, Any]] = {
    "passivo": {"label": "Passivo (padrão)", "active": False, "modules": sorted(PASSIVE_MODULES)},
    "ativo": {"label": "Ativo (somente alvos autorizados)", "active": True,
              "modules": sorted(set(PASSIVE_MODULES) | set(ACTIVE_DEFAULT_MODULES)),
              "optional": sorted(ACTIVE_OPTIONAL_MODULES)},
}

# Mapeamento de tipos de evento do SpiderFoot para os tipos da plataforma.
LOOKALIKE_TYPES = {"SIMILARDOMAIN"}
ASSET_TYPES = {
    "INTERNET_NAME", "INTERNET_NAME_UNRESOLVED", "DOMAIN_NAME", "DOMAIN_NAME_PARENT", "IP_ADDRESS", "IPV6_ADDRESS",
    "NETBLOCK_OWNER", "NETBLOCKV6_OWNER", "NETBLOCK_MEMBER", "TCP_PORT_OPEN", "TCP_PORT_OPEN_BANNER", "UDP_PORT_OPEN",
    "UDP_PORT_OPEN_INFO", "WEBSERVER_BANNER", "WEBSERVER_TECHNOLOGY", "SOFTWARE_USED", "OPERATING_SYSTEM",
    "SSL_CERTIFICATE_EXPIRED", "SSL_CERTIFICATE_EXPIRING", "SSL_CERTIFICATE_MISMATCH", "SSL_CERTIFICATE_ISSUED",
    "PROVIDER_DNS", "PROVIDER_MAIL", "PROVIDER_HOSTING", "CO_HOSTED_SITE", "AFFILIATE_INTERNET_NAME", "DNS_SPF",
    "DNS_TEXT", "BGP_AS_OWNER", "BGP_AS_MEMBER",
}
VULN_TYPES = {"VULNERABILITY_CVE_CRITICAL", "VULNERABILITY_CVE_HIGH", "VULNERABILITY_CVE_MEDIUM",
              "VULNERABILITY_CVE_LOW", "VULNERABILITY_GENERAL", "VULNERABILITY_DISCLOSURE"}
CREDENTIAL_TYPES = {"EMAILADDR_COMPROMISED", "PASSWORD_COMPROMISED", "HASH_COMPROMISED", "PHONE_NUMBER_COMPROMISED",
                    "LEAKSITE_URL", "LEAKSITE_CONTENT", "ACCOUNT_EXTERNAL_OWNED_COMPROMISED"}
ACCOUNT_TYPES = {"ACCOUNT_EXTERNAL_OWNED", "SOCIAL_MEDIA", "USERNAME"}
EMAIL_TYPES = {"EMAILADDR", "EMAILADDR_GENERIC", "EMAILADDR_DELIVERABLE", "EMAILADDR_UNDELIVERABLE"}
SKIP_TYPES = {"ROOT", "TARGET_WEB_CONTENT", "TARGET_WEB_CONTENT_TYPE", "SSL_CERTIFICATE_RAW", "DOMAIN_WHOIS",
              "NETBLOCK_WHOIS", "SIMILARDOMAIN_WHOIS", "CO_HOSTED_SITE_DOMAIN_WHOIS", "AFFILIATE_DOMAIN_WHOIS",
              "LINKED_URL_INTERNAL", "LINKED_URL_EXTERNAL", "SEARCH_ENGINE_WEB_CONTENT", "HTTP_CODE",
              "WEBSERVER_HTTPHEADERS", "TARGET_WEB_COOKIE", "WEBSERVER_STRANGEHEADER", "BASE64_DATA"}
VULN_SEVERITY = {"VULNERABILITY_CVE_CRITICAL": "alto", "VULNERABILITY_CVE_HIGH": "alto",
                 "VULNERABILITY_CVE_MEDIUM": "médio", "VULNERABILITY_CVE_LOW": "baixo"}
HIGH_RISK_PORTS = {21, 23, 445, 1433, 3306, 3389, 5432, 5900, 6379, 9200, 27017}
RISKY_DOMAIN_WORDS = ("login", "secure", "seguro", "conta", "account", "verify", "verifica", "pagamento", "payment",
                      "boleto", "pix", "suporte", "support", "senha", "password", "atualiza", "update", "promo",
                      "premio", "sorteio", "cliente", "portal", "webmail", "sso", "rh", "vagas")


# ============================================================================ erros
class SpiderFootDisabled(PermissionError):
    """Integração desativada ou pré-condição de configuração ausente (HTTP 409)."""


class SpiderFootForbidden(Exception):
    """Operação bloqueada por política (perfil ativo sem as três travas) — HTTP 403."""


class SpiderFootConflict(Exception):
    """Estado do escaneamento não permite a operação (HTTP 409)."""


class SpiderFootRejected(ValueError):
    """O SpiderFoot recusou a requisição (ex.: alvo não reconhecido) — HTTP 400."""


class SpiderFootError(RuntimeError):
    """SpiderFoot inacessível, com erro interno ou resposta inesperada — HTTP 502."""


# ============================================================================ banco
SCHEMA = """
CREATE TABLE IF NOT EXISTS spiderfoot_scans (
 scan_id TEXT PRIMARY KEY, name TEXT NOT NULL, target TEXT NOT NULL, term TEXT, profile TEXT NOT NULL,
 modules_json TEXT NOT NULL, status TEXT NOT NULL, origin TEXT NOT NULL DEFAULT 'cti', created_at TEXT NOT NULL,
 updated_at TEXT NOT NULL, imported_at TEXT, summary_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS spiderfoot_findings (
 id TEXT PRIMARY KEY, type TEXT NOT NULL, content TEXT NOT NULL, classification TEXT NOT NULL,
 confidence INTEGER NOT NULL, target TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
 first_scan_id TEXT NOT NULL, last_scan_id TEXT NOT NULL, data_json TEXT NOT NULL, imported_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_spiderfoot_findings_target ON spiderfoot_findings(target, type);
CREATE TABLE IF NOT EXISTS spiderfoot_scan_findings (
 scan_id TEXT NOT NULL, finding_id TEXT NOT NULL, PRIMARY KEY (scan_id, finding_id)
);
CREATE TABLE IF NOT EXISTS spiderfoot_scope (
 domain TEXT PRIMARY KEY, note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS spiderfoot_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS active_audit (
 id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, actor TEXT, action TEXT NOT NULL, target TEXT,
 authorization_ref TEXT, modules TEXT, outcome TEXT NOT NULL, detail TEXT
);
"""
SCHEMA_VERSION = "1"
# Colunas acrescentadas depois da criação inicial (migração aditiva, nunca destrutiva).
_ADDED_COLUMNS: dict[str, dict[str, str]] = {
    "spiderfoot_scans": {"origin": "TEXT NOT NULL DEFAULT 'cti'", "imported_at": "TEXT",
                         "summary_json": "TEXT NOT NULL DEFAULT '{}'", "term": "TEXT"},
    "spiderfoot_findings": {"imported_json": "TEXT NOT NULL DEFAULT '{}'"},
    "spiderfoot_scope": {"note": "TEXT NOT NULL DEFAULT ''", "kind": "TEXT NOT NULL DEFAULT 'domain'",
                         "responsible": "TEXT NOT NULL DEFAULT ''", "reference": "TEXT NOT NULL DEFAULT ''",
                         "valid_until": "TEXT", "created_by": "TEXT", "large_confirmed": "INTEGER NOT NULL DEFAULT 0"},
}


def migrate(conn) -> None:
    """Cria/atualiza as tabelas do SpiderFoot sem tocar nas tabelas existentes da plataforma."""
    conn.executescript(SCHEMA)
    for table, columns in _ADDED_COLUMNS.items():
        have = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        for column, ddl in columns.items():
            if column not in have:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
    conn.execute("INSERT INTO spiderfoot_meta(key,value,updated_at) VALUES ('schema_version',?,?) "
                 "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (SCHEMA_VERSION, utcnow()))


def _run(fn):
    with connection() as conn:
        migrate(conn)
        return fn(conn)


def _meta_set(key: str, value: Any) -> None:
    _run(lambda c: c.execute("INSERT INTO spiderfoot_meta(key,value,updated_at) VALUES (?,?,?) ON CONFLICT(key) "
                             "DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                             (key, json.dumps(value, ensure_ascii=False), utcnow())))


def _meta_get(key: str, default: Any = None) -> Any:
    row = _run(lambda c: c.execute("SELECT value FROM spiderfoot_meta WHERE key=?", (key,)).fetchone())
    if not row:
        return default
    try:
        return json.loads(row[0])
    except ValueError:
        return default


def _record_run(action: str, ok: bool, detail: str) -> None:
    _meta_set("last_run", {"at": utcnow(), "action": action, "ok": bool(ok), "detail": str(detail)[:300]})
    if not ok:
        _meta_set("last_error", {"at": utcnow(), "action": action, "detail": str(detail)[:300]})


# ============================================================================ validação
def normalize_domain(value: str) -> str:
    value = str(value or "").strip().lower().rstrip(".")
    if value.startswith(("http://", "https://")):
        value = (urlsplit(value).hostname or "").lower().rstrip(".")
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Domínio inválido.") from exc
    if not DOMAIN_RE.fullmatch(value):
        raise ValueError("Informe um domínio público válido, por exemplo empresa.com.br")
    return value


def validate_scan_id(scan_id: str) -> str:
    scan_id = str(scan_id or "").strip()
    if not SCAN_ID_RE.fullmatch(scan_id):
        raise ValueError("Identificador de escaneamento inválido.")
    return scan_id


def _host_is_local(host: str, resolver=socket.getaddrinfo) -> bool:
    host = host.strip("[]").lower()
    if host == "localhost":
        return True
    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            addresses = [ipaddress.ip_address(a[4][0].split("%")[0]) for a in resolver(host, None)]
        except (OSError, ValueError):
            return False
    return bool(addresses) and all(a.is_loopback or (a.is_private and not a.is_link_local) for a in addresses)


def validate_base_url(url: str, allow_remote: bool = False, resolver=socket.getaddrinfo) -> str:
    """Aceita somente http(s), sem credenciais na URL, e — por padrão — apenas localhost/rede privada."""
    url = str(url or "").strip().rstrip("/")
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError("CTI_SPIDERFOOT_URL precisa ser http(s)://host:porta.")
    if parts.username or parts.password:
        raise ValueError("Não coloque usuário/senha na URL; cadastre SPIDERFOOT_CREDENTIALS no cofre.")
    if parts.query or parts.fragment:
        raise ValueError("CTI_SPIDERFOOT_URL não pode ter parâmetros nem fragmento.")
    if not allow_remote and not _host_is_local(parts.hostname, resolver):
        raise ValueError("CTI_SPIDERFOOT_URL fora de localhost/rede privada. Para outro destino, defina "
                         "CTI_SPIDERFOOT_ALLOW_REMOTE_URL=true (use HTTPS e autenticação).")
    return url


def _require_enabled() -> Any:
    cfg = settings()
    if not cfg.spiderfoot_enabled:
        raise SpiderFootDisabled("Integração SpiderFoot desativada. Defina CTI_SPIDERFOOT_ENABLED=true no .env e reinicie.")
    return cfg


# ============================================================================ cliente HTTP
def _credentials(override: str | None = None) -> tuple[str, str] | None:
    raw = override
    if raw is None:
        from .vault import get_runtime_secret
        raw = get_runtime_secret(SECRET_NAME)
    if not raw:
        return None
    user, sep, password = raw.partition(":")
    if not sep or not user or not password:
        raise SpiderFootDisabled("SPIDERFOOT_CREDENTIALS deve estar no formato usuario:senha.")
    return user, password


def _auth(credentials: tuple[str, str] | None, mode: str):
    if not credentials:
        return None
    if mode == "basic":
        return requests.auth.HTTPBasicAuth(*credentials)
    return requests.auth.HTTPDigestAuth(*credentials)


def _read_limited(resp) -> bytes:
    chunks, size = [], 0
    iterator = resp.iter_content(65536) if hasattr(resp, "iter_content") else [getattr(resp, "content", b"")]
    for chunk in iterator:
        if not chunk:
            continue
        size += len(chunk)
        if size > MAX_BYTES:
            raise SpiderFootError("Resposta do SpiderFoot excede 25 MB; reduza o escopo do escaneamento.")
        chunks.append(chunk)
    return b"".join(chunks)


def _error_message(payload: Any) -> str:
    if isinstance(payload, dict):
        err = payload.get("error")
        if isinstance(err, dict):
            return str(err.get("message") or "")[:300]
        if isinstance(err, str):
            return err[:300]
    if isinstance(payload, list) and len(payload) == 2 and payload[0] == "ERROR":
        return str(payload[1])[:300]
    return ""


def request(method: str, path: str, *, params: dict | None = None, data: dict | None = None,
            session: requests.Session | None = None, credentials: str | None = None) -> Any:
    """Chamada HTTP ao SpiderFoot com Accept JSON, sem redirecionamentos e com limite de tamanho."""
    cfg = _require_enabled()
    try:
        base = validate_base_url(cfg.spiderfoot_url, cfg.spiderfoot_allow_remote_url)
    except ValueError as exc:
        raise SpiderFootDisabled(str(exc)) from exc
    auth = _auth(_credentials(credentials), cfg.spiderfoot_auth)
    http = session or _session_factory()
    try:
        resp = http.request(method, base + path, params=params, data=data, auth=auth, timeout=cfg.spiderfoot_timeout,
                            allow_redirects=False, stream=True,
                            headers={"Accept": "application/json", "User-Agent": f"CTI/{__version__}"})
    except requests.Timeout as exc:
        raise SpiderFootError(f"Tempo limite excedido ao contatar o SpiderFoot ({cfg.spiderfoot_timeout}s).") from exc
    except requests.RequestException as exc:
        raise SpiderFootError(f"SpiderFoot inacessível em {base} ({type(exc).__name__}). "
                              "Confirme se ele está em execução.") from exc
    code = int(getattr(resp, "status_code", 0) or 0)
    if 300 <= code < 400:
        raise SpiderFootError("O SpiderFoot respondeu com redirecionamento; revise CTI_SPIDERFOOT_URL ou o cabeçalho Accept.")
    if code == 401:
        raise SpiderFootError("O SpiderFoot exigiu autenticação. Cadastre SPIDERFOOT_CREDENTIALS (usuario:senha) no cofre.")
    body = _read_limited(resp)
    text = body.decode("utf-8", "replace").strip()
    try:
        payload = json.loads(text) if text else None
    except ValueError:
        if code >= 400:
            raise SpiderFootError(f"SpiderFoot retornou HTTP {code}.")
        raise SpiderFootError("Resposta inesperada do SpiderFoot (não é JSON). Verifique se a URL aponta para o SpiderFoot 4.x.")
    if code == 404:
        raise LookupError(_error_message(payload) or "Recurso não encontrado no SpiderFoot.")
    if code == 400:
        raise SpiderFootConflict(_error_message(payload) or "O SpiderFoot recusou a operação.")
    if code >= 400:
        raise SpiderFootError(f"SpiderFoot retornou HTTP {code}{': ' + _error_message(payload) if _error_message(payload) else ''}.")
    return payload


# ============================================================================ operações
_probe_cache: dict[str, Any] = {}


def probe(force: bool = False) -> dict[str, Any]:
    """Sonda rápida (3 s, cache de 60 s) de /ping para mostrar "SpiderFoot não encontrado" sem cascata de erros."""
    cfg = settings()
    key = cfg.spiderfoot_url
    hit = _probe_cache.get(key)
    if hit and not force and time.time() - hit["t"] < 60:
        return hit["r"]
    try:
        base = validate_base_url(cfg.spiderfoot_url, cfg.spiderfoot_allow_remote_url)
        resp = _session_factory().request("GET", base + "/ping", timeout=3, allow_redirects=False,
                                          headers={"Accept": "application/json", "User-Agent": f"CTI/{__version__}"})
        ok = int(getattr(resp, "status_code", 0) or 0) in (200, 401)
        r = {"reachable": ok, "detail": None if ok else f"HTTP {getattr(resp, 'status_code', '?')}"}
    except (requests.RequestException, ValueError, OSError) as exc:
        r = {"reachable": False, "detail": type(exc).__name__}
    if not r["reachable"]:
        r["message"] = f"SpiderFoot não encontrado em {cfg.spiderfoot_url} — veja docs/SPIDERFOOT.md"
    _probe_cache[key] = {"t": time.time(), "r": r}
    return r


def status(check: bool = False) -> dict[str, Any]:
    """Estado do conector para o painel de integrações (só contata o SpiderFoot se ``check=True``)."""
    cfg = settings()
    url_error = None
    try:
        validate_base_url(cfg.spiderfoot_url, cfg.spiderfoot_allow_remote_url)
    except ValueError as exc:
        url_error = str(exc)
    from . import vault
    unlocked = vault.is_unlocked()
    has_credentials = bool(vault.get_runtime_secret(SECRET_NAME)) if unlocked else None
    reach = None
    if not cfg.spiderfoot_enabled:
        state = "desativado"
    elif url_error:
        state = "url_bloqueada"
    else:
        state = "habilitado"
        if check:
            reach = probe()
            if not reach["reachable"]:
                state = "nao_encontrado"
    return {
        "name": SOURCE, "label": "SpiderFoot 4.0 (instância externa)", "status": state, "enabled": cfg.spiderfoot_enabled,
        "purpose": "OSINT complementar: subdomínios, domínios parecidos, ativos expostos e reputação, importados para "
                   "marca, postura externa e histórico.",
        "url": cfg.spiderfoot_url, "url_error": url_error, "timeout": cfg.spiderfoot_timeout,
        "allow_active": cfg.spiderfoot_allow_active, "allow_remote_url": cfg.spiderfoot_allow_remote_url,
        "external_lookups": cfg.external_lookups, "auth_mode": cfg.spiderfoot_auth,
        "key_required": False, "secret_name": SECRET_NAME, "credentials_configured": has_credentials,
        "last_run": _meta_get("last_run"), "last_error": _meta_get("last_error"),
        "scope_count": len(list_scope()), "default_profile": "passivo", "reachability": reach,
        "not_found_message": reach.get("message") if reach else None,
        "active_window": active_window(),
        "profiles": {k: {"label": v["label"], "active": v["active"], "modules": v["modules"],
                         "optional": v.get("optional", [])} for k, v in PROFILES.items()},
        "module_descriptions": {**PASSIVE_MODULES, **ACTIVE_MODULES},
        "limits": [
            "Componente externo: o SpiderFoot 4.0 (última versão estável, 2022) é executado e atualizado à parte.",
            "Perfil ativo liberado por padrão (CTI_SPIDERFOOT_ALLOW_ACTIVE=true), mas cada varredura exige alvo no escopo com "
            "autorização válida, administrador (papel admin + sessão do cofre), confirmação e o nome do alvo digitado.",
            "Somente URLs http(s) para localhost/rede privada, salvo CTI_SPIDERFOOT_ALLOW_REMOTE_URL=true.",
            "Resultados são sinais: presença em uma única fonte nunca confirma malícia.",
            "Módulos com chave (VirusTotal, OTX, HIBP…) usam as chaves cadastradas no próprio SpiderFoot.",
        ],
    }


def ping(session: requests.Session | None = None, credentials: str | None = None) -> dict[str, Any]:
    started = time.monotonic()
    try:
        data = request("GET", "/ping", session=session, credentials=credentials)
        if not (isinstance(data, list) and len(data) >= 2 and data[0] == "SUCCESS"):
            raise SpiderFootError("Resposta inesperada do /ping; a URL não parece ser de um SpiderFoot 4.x.")
    except (SpiderFootError, LookupError, SpiderFootConflict) as exc:
        _record_run("teste", False, str(exc))
        raise
    version = str(data[1])[:40]
    result = {"ok": True, "version": version, "latency_ms": int((time.monotonic() - started) * 1000),
              "message": f"SpiderFoot {version} respondeu em {settings().spiderfoot_url}"}
    if not version.startswith("4."):
        result["warning"] = "Versão diferente da 4.x validada pelo CTI; confira os resultados."
    _record_run("teste", True, result["message"])
    return result


_SUFFIX_LABELS = {"com", "net", "org", "gov", "edu", "mil", "int", "co", "br", "uk", "io", "info", "biz", "app", "dev",
                  "us", "eu", "pt", "ar", "mx", "de", "fr", "es", "it", "jp", "cn", "in", "ru", "nl", "au", "ca",
                  "ind", "adv", "eng", "tec", "art", "srv", "inf", "emp", "ong", "online", "site", "store", "tech"}


def _derive_term(domain: str) -> str:
    """Nome monitorado padrão: rótulo registrável do domínio (vpn.empresa.com.br → empresa)."""
    labels = [l for l in domain.split(".") if l]
    while len(labels) > 1 and labels[-1] in _SUFFIX_LABELS:
        labels.pop()
    label = labels[-1] if labels else domain
    return label if len(label) >= 3 else domain


def _validate_term(term: str | None, domain: str) -> str:
    from .news import validate_term
    return validate_term(term or _derive_term(domain))


def active_gate(target: str, *, admin_ok: bool, confirm_active: bool, confirm_target: str | None,
                actor: str | None = None, modules: list[str] | None = None, action: str = "varredura ativa") -> dict[str, Any]:
    """Travas de qualquer varredura ativa (SpiderFoot ativo ou nuclei). Registra a tentativa na auditoria."""
    cfg = settings()
    missing = []
    row = scope_match(target)
    auth_state = authorization_state(row) if row else ("ausente", "")
    if not cfg.spiderfoot_allow_active:
        missing.append("CTI_SPIDERFOOT_ALLOW_ACTIVE=false no .env (perfil ativo desligado)")
    if not row:
        missing.append(f"inclua {target} no escopo autorizado")
    elif auth_state[0] != "valida":
        missing.append(auth_state[1])
    if not admin_ok:
        missing.append("entre como administrador (papel admin + sessão do cofre)")
    if not confirm_active:
        missing.append("confirme explicitamente o perfil ativo (confirm_active=true)")
    if (confirm_target or "").strip().lower() != target.lower():
        missing.append("digite o nome exato do alvo na confirmação")
    if not in_window():
        missing.append(f"fora da janela permitida ({active_window()})")
    ref = (row or {}).get("reference") or ""
    if missing:
        audit(action, target, "bloqueada", "; ".join(missing), actor, ref, modules)
        raise SpiderFootForbidden("Perfil ativo bloqueado: " + "; ".join(missing) + ".")
    return {"scope": row, "authorization_ref": ref}


def start_scan(target: str, profile: str = "passivo", *, name: str | None = None, term: str | None = None,
               modules: list[str] | None = None, confirm_active: bool = False, admin_ok: bool = False,
               confirm_target: str | None = None, actor: str | None = None,
               session: requests.Session | None = None) -> dict[str, Any]:
    cfg = _require_enabled()
    if not cfg.external_lookups:
        raise SpiderFootDisabled("Consultas externas desativadas (CTI_EXTERNAL_LOOKUPS=false); o SpiderFoot consultaria "
                                 "fontes externas em nome do CTI.")
    profile = (profile or "passivo").strip().lower()
    if profile not in PROFILES:
        raise ValueError("Perfil inválido. Use 'passivo' ou 'ativo'.")
    domain = normalize_target(target) if PROFILES[profile]["active"] else normalize_domain(target)
    gate = None
    if PROFILES[profile]["active"]:
        gate = active_gate(domain, admin_ok=admin_ok, confirm_active=confirm_active, confirm_target=confirm_target,
                           actor=actor, modules=modules)
    allowed = PROFILES[profile]["modules"] + PROFILES[profile].get("optional", [])
    chosen = sorted(set(modules)) if modules else list(allowed)
    bad = [m for m in chosen if not MODULE_RE.fullmatch(str(m)) or m not in allowed]
    if bad:
        raise ValueError(f"Módulos fora do perfil {profile}: {', '.join(map(str, bad[:10]))}")
    if not chosen:
        raise ValueError("Selecione ao menos um módulo.")
    term = _validate_term(term, domain) if not _is_ip(domain) else (term or "ativo")
    clean_name = re.sub(r"[^\w .:@-]", "", name or f"CTI {profile} {domain} {datetime.now(timezone.utc):%Y-%m-%d %H:%M}")[:100]
    if not clean_name.strip():
        raise ValueError("Nome do escaneamento inválido.")
    try:
        data = request("POST", "/startscan", session=session,
                       data={"scanname": clean_name, "scantarget": domain, "modulelist": ",".join(chosen),
                             "typelist": "", "usecase": ""})
    except (SpiderFootError, SpiderFootConflict) as exc:
        _record_run("início de escaneamento", False, str(exc))
        if isinstance(exc, SpiderFootConflict):
            raise SpiderFootRejected(str(exc)) from exc
        raise
    if isinstance(data, list) and len(data) == 2 and data[0] == "ERROR":
        _record_run("início de escaneamento", False, str(data[1]))
        raise SpiderFootRejected(f"O SpiderFoot recusou o escaneamento: {str(data[1])[:200]}")
    if not (isinstance(data, list) and len(data) == 2 and data[0] == "SUCCESS" and SCAN_ID_RE.fullmatch(str(data[1]))):
        _record_run("início de escaneamento", False, "resposta inesperada")
        raise SpiderFootError("Resposta inesperada do /startscan.")
    scan_id = str(data[1])
    now = utcnow()
    _run(lambda c: c.execute(
        "INSERT INTO spiderfoot_scans(scan_id,name,target,term,profile,modules_json,status,origin,created_at,updated_at,summary_json) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(scan_id) DO UPDATE SET status=excluded.status, updated_at=excluded.updated_at",
        (scan_id, clean_name, domain, term, profile, json.dumps(chosen), "STARTING", "cti", now, now, "{}")))
    _record_run("início de escaneamento", True, f"{scan_id} · {domain} · perfil {profile}")
    if gate:
        audit("varredura ativa (SpiderFoot)", domain, "iniciada", f"scan {scan_id}", actor, gate["authorization_ref"], chosen)
    return {"scan_id": scan_id, "name": clean_name, "target": domain, "term": term, "profile": profile,
            "modules": chosen, "status": "STARTING", "created_at": now}


def _local_scan(scan_id: str) -> dict[str, Any] | None:
    row = _run(lambda c: c.execute("SELECT * FROM spiderfoot_scans WHERE scan_id=?", (scan_id,)).fetchone())
    if not row:
        return None
    data = dict(row)
    data["modules"] = json.loads(data.pop("modules_json") or "[]")
    data["summary"] = json.loads(data.pop("summary_json") or "{}")
    return data


def scan_status(scan_id: str, session: requests.Session | None = None) -> dict[str, Any]:
    scan_id = validate_scan_id(scan_id)
    data = request("GET", "/scanstatus", params={"id": scan_id}, session=session)
    if data in ([], None, ""):
        raise LookupError("Escaneamento não encontrado no SpiderFoot.")
    if not (isinstance(data, list) and len(data) >= 6):
        raise SpiderFootError("Resposta inesperada do /scanstatus.")
    risk = data[6] if len(data) > 6 and isinstance(data[6], dict) else {}
    out = {"scan_id": scan_id, "name": str(data[0])[:200], "target": str(data[1])[:253], "created": data[2],
           "started": data[3], "ended": data[4], "status": str(data[5])[:40],
           "risk_matrix": {k: int(v) for k, v in risk.items() if isinstance(v, (int, float))}}
    local = _local_scan(scan_id)
    if local:
        _run(lambda c: c.execute("UPDATE spiderfoot_scans SET status=?, updated_at=? WHERE scan_id=?",
                                 (out["status"], utcnow(), scan_id)))
        out.update(profile=local["profile"], term=local["term"], origin=local["origin"], imported_at=local["imported_at"])
    else:
        out.update(profile=None, term=None, origin="spiderfoot", imported_at=None)
    return out


def stop_scan(scan_id: str, session: requests.Session | None = None) -> dict[str, Any]:
    scan_id = validate_scan_id(scan_id)
    request("GET", "/stopscan", params={"id": scan_id}, session=session)
    _run(lambda c: c.execute("UPDATE spiderfoot_scans SET status='ABORT-REQUESTED', updated_at=? WHERE scan_id=?",
                             (utcnow(), scan_id)))
    _record_run("parada de escaneamento", True, scan_id)
    return {"scan_id": scan_id, "status": "ABORT-REQUESTED", "message": "Parada solicitada ao SpiderFoot."}


def local_scans(limit: int = 200) -> list[dict[str, Any]]:
    limit = max(1, min(1000, int(limit)))
    rows = _run(lambda c: c.execute("SELECT scan_id FROM spiderfoot_scans ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall())
    return [_local_scan(r[0]) for r in rows]


def list_scans(remote: bool = True, session: requests.Session | None = None) -> dict[str, Any]:
    """Escaneamentos registrados no CTI, mesclados com a lista do SpiderFoot quando disponível."""
    local = {s["scan_id"]: s for s in local_scans()}
    remote_info: dict[str, Any] = {"ok": None, "error": None}
    merged: dict[str, dict] = {}
    if remote:
        try:
            rows = request("GET", "/scanlist", session=session)
            if not isinstance(rows, list):
                raise SpiderFootError("Resposta inesperada do /scanlist.")
            for r in rows:
                if not (isinstance(r, list) and len(r) >= 7 and SCAN_ID_RE.fullmatch(str(r[0]))):
                    continue
                sid = str(r[0])
                loc = local.get(sid) or {}
                merged[sid] = {"scan_id": sid, "name": str(r[1])[:200], "target": str(r[2])[:253], "created": r[3],
                               "started": r[4], "ended": r[5], "status": str(r[6])[:40],
                               "events": r[7] if len(r) > 7 and isinstance(r[7], int) else None,
                               "risk_matrix": r[8] if len(r) > 8 and isinstance(r[8], dict) else {},
                               "profile": loc.get("profile"), "term": loc.get("term"),
                               "origin": loc.get("origin", "spiderfoot"), "imported_at": loc.get("imported_at")}
            remote_info["ok"] = True
        except (SpiderFootError, SpiderFootDisabled, LookupError, SpiderFootConflict) as exc:
            remote_info = {"ok": False, "error": str(exc)}
    for sid, loc in local.items():
        if sid not in merged:
            merged[sid] = {"scan_id": sid, "name": loc["name"], "target": loc["target"], "created": loc["created_at"],
                           "started": None, "ended": None, "status": loc["status"], "events": None, "risk_matrix": {},
                           "profile": loc["profile"], "term": loc["term"], "origin": loc["origin"],
                           "imported_at": loc["imported_at"]}
    scans = sorted(merged.values(), key=lambda s: str(s.get("created") or ""), reverse=True)
    return {"scans": scans, "count": len(scans), "remote": remote_info}


# ============================================================================ resultados e normalização
def _to_iso(value: Any) -> str:
    if isinstance(value, (int, float)) and value > 0:
        return datetime.fromtimestamp(value, timezone.utc).isoformat()
    text = str(value or "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            # O SpiderFoot grava o horário local do servidor; convertemos para UTC.
            return datetime.strptime(text, fmt).astimezone(timezone.utc).isoformat()
        except ValueError:
            continue
    return utcnow()


def _raw_from_rows(rows: Iterable[Any]) -> list[dict[str, Any]]:
    """Aceita o formato de /scanexportjsonmulti (dicts) e o de /scaneventresults (listas)."""
    out = []
    for r in rows:
        if isinstance(r, dict) and "event_type" in r:
            out.append({"event_type": str(r.get("event_type") or ""), "data": str(r.get("data") or ""),
                        "source_data": str(r.get("source_data") or ""), "module": str(r.get("module") or ""),
                        "last_seen": r.get("last_seen"), "false_positive": bool(r.get("false_positive")),
                        "confidence": 100, "scan_target": str(r.get("scan_target") or "")})
        elif isinstance(r, list) and len(r) >= 11:
            # [lastseen, data, source_data, module, confidence, visibility, risk, hash, fp, parent_fp, type]
            out.append({"event_type": str(r[10] or ""), "data": html.unescape(str(r[1] or "")),
                        "source_data": html.unescape(str(r[2] or "")), "module": str(r[3] or ""),
                        "last_seen": r[0], "false_positive": bool(r[8]),
                        "confidence": int(r[4]) if isinstance(r[4], (int, float)) else 100, "scan_target": ""})
        if len(out) >= MAX_EVENTS:
            break
    return out


def fetch_raw(scan_id: str, session: requests.Session | None = None) -> list[dict[str, Any]]:
    scan_id = validate_scan_id(scan_id)
    try:
        data = request("GET", "/scanexportjsonmulti", params={"ids": scan_id}, session=session)
        if not isinstance(data, list):
            raise SpiderFootError("Resposta inesperada do /scanexportjsonmulti.")
    except SpiderFootError:
        data = request("GET", "/scaneventresults", params={"id": scan_id, "eventType": "ALL"}, session=session)
        if not isinstance(data, list):
            raise SpiderFootError("Resposta inesperada do /scaneventresults.")
    return _raw_from_rows(data)


def _strip_sf(text: str) -> tuple[str, list[str]]:
    links = re.findall(r"<SFURL>(.*?)</SFURL>", text or "", flags=re.S)
    clean = re.sub(r"<SFURL>.*?</SFURL>", "", text or "", flags=re.S)
    clean = re.sub(r"\s+", " ", clean).strip()
    return clean, [l.strip()[:500] for l in links if l.strip().startswith(("http://", "https://"))][:5]


def _platform_type(event_type: str) -> str | None:
    et = event_type.upper()
    if et in SKIP_TYPES or et.startswith("RAW_"):
        return None
    if et in LOOKALIKE_TYPES:
        return "dominio_parecido"
    if et.startswith("MALICIOUS_") or et.startswith("BLACKLISTED_"):
        return "ioc"
    if et in VULN_TYPES:
        return "vulnerabilidade"
    if et in CREDENTIAL_TYPES:
        return "credencial_exposta"
    if et in ASSET_TYPES:
        return "ativo_exposto"
    if et in ACCOUNT_TYPES:
        return "conta"
    if et in EMAIL_TYPES:
        return "email"
    return "informativo"


def _ioc_indicator(content: str, source_data: str) -> str:
    match = re.findall(r"\[([^\[\]]{3,300})\]", content)
    for candidate in reversed(match):
        candidate = candidate.strip()
        if re.fullmatch(r"[\w.:/\-%?=&@]+", candidate):
            return candidate
    return (source_data or content).strip()


def _key(ptype: str, event_type: str, content: str, source_data: str) -> tuple[str, str]:
    """Chave de deduplicação e conteúdo exibido."""
    if ptype == "ioc":
        indicator = _ioc_indicator(content, source_data)
        return indicator.lower(), indicator
    if ptype in {"dominio_parecido"}:
        return content.lower().rstrip("."), content.lower().rstrip(".")
    if ptype == "ativo_exposto" and event_type in {"TCP_PORT_OPEN", "UDP_PORT_OPEN"}:
        return content.lower(), content
    return f"{event_type}|{content.lower()}", content


def finding_id(ptype: str, key: str) -> str:
    return hashlib.sha256(f"{SOURCE}|{ptype}|{key}".encode()).hexdigest()[:24]


def _port_of(content: str) -> int | None:
    m = re.search(r":(\d{1,5})$", content.strip())
    return int(m.group(1)) if m else None


def classify(ptype: str, event_types: set[str], modules: set[str], content: str) -> tuple[str, int, str]:
    """Retorna (classificação, confiança 0-100, severidade). Uma única fonte nunca gera 'confirmado'."""
    n = len(modules)
    if ptype in {"ioc", "credencial_exposta"}:
        if n >= 2:
            return "confirmado", min(95, 60 + 15 * n), "alto"
        return "suspeito", 50, "médio"
    if ptype == "dominio_parecido":
        words = [w for w in RISKY_DOMAIN_WORDS if w in content]
        if words:
            return "suspeito", 60, "alto"
        return "não verificado", 40, "médio"
    if ptype == "vulnerabilidade":
        sev = next((VULN_SEVERITY[t] for t in event_types if t in VULN_SEVERITY), "médio")
        return "não verificado", 40, sev
    if ptype == "ativo_exposto":
        if event_types & {"TCP_PORT_OPEN", "UDP_PORT_OPEN"} and (_port_of(content) or 0) in HIGH_RISK_PORTS:
            return "não verificado", 50, "alto"
        if event_types & {"SSL_CERTIFICATE_EXPIRED", "SSL_CERTIFICATE_MISMATCH"}:
            return "não verificado", 50, "médio"
        return "não verificado", 40, "baixo"
    return "não verificado", 30, "informativo"


def normalize_events(raw: list[dict[str, Any]], scan_id: str, target: str = "") -> dict[str, Any]:
    """Converte eventos do SpiderFoot no modelo JSON da plataforma, agrupando duplicados."""
    groups: dict[str, dict[str, Any]] = {}
    ignored = {"false_positive": 0, "raw_or_noise": 0, "invalid": 0}
    for ev in raw[:MAX_EVENTS]:
        et = str(ev.get("event_type") or "").upper()[:60]
        if ev.get("false_positive"):
            ignored["false_positive"] += 1
            continue
        ptype = _platform_type(et)
        if not ptype:
            ignored["raw_or_noise"] += 1
            continue
        content, links = _strip_sf(str(ev.get("data") or ""))
        source_data, _ = _strip_sf(str(ev.get("source_data") or ""))
        content, source_data = content[:500], source_data[:300]
        if not content:
            ignored["invalid"] += 1
            continue
        key, shown = _key(ptype, et, content, source_data)
        if ptype == "dominio_parecido":
            try:
                shown = key = normalize_domain(shown)
            except ValueError:
                ignored["invalid"] += 1
                continue
        fid = finding_id(ptype, key)
        g = groups.setdefault(fid, {"id": fid, "type": ptype, "content": shown[:500], "event_types": set(),
                                    "modules": set(), "links": [], "sources": [], "timestamp": None,
                                    "sf_confidence": 100, "raw_contents": []})
        g["event_types"].add(et)
        if ev.get("module"):
            g["modules"].add(str(ev["module"])[:60])
        g["links"] += [l for l in links if l not in g["links"]][:5]
        if source_data and source_data not in g["sources"] and len(g["sources"]) < 10:
            g["sources"].append(source_data)
        if content not in g["raw_contents"] and len(g["raw_contents"]) < 5:
            g["raw_contents"].append(content)
        ts = _to_iso(ev.get("last_seen"))
        g["timestamp"] = max(g["timestamp"] or ts, ts)
        g["sf_confidence"] = min(g["sf_confidence"], int(ev.get("confidence") or 100))
        target = target or str(ev.get("scan_target") or "")
    findings = [_finding(g, scan_id, target) for g in groups.values()]
    order = {"alto": 0, "médio": 1, "baixo": 2, "informativo": 3}
    findings.sort(key=lambda f: (order.get(f["metadata"]["severity"], 9), f["type"], f["content"]))
    return {"findings": findings, "ignored": ignored, "raw_count": len(raw)}


def _finding(g: dict[str, Any], scan_id: str, target: str) -> dict[str, Any]:
    classification, confidence, severity = classify(g["type"], g["event_types"], g["modules"], g["content"])
    confidence = max(0, min(100, round(confidence * max(0, min(100, g["sf_confidence"])) / 100)))
    evidence = [f"Módulos do SpiderFoot: {', '.join(sorted(g['modules'])) or 'não informado'}",
                f"Tipos de evento: {', '.join(sorted(g['event_types']))}",
                f"Escaneamento SpiderFoot {scan_id}"]
    if g["sources"]:
        evidence.append("Dado de origem: " + "; ".join(g["sources"][:3]))
    if g["type"] in {"ioc", "credencial_exposta"} and len(g["modules"]) < 2:
        evidence.append("Somente uma fonte apontou este sinal: tratar como suspeito até validação.")
    if g["type"] in {"vulnerabilidade", "ativo_exposto"}:
        evidence.append("Associação pública/observada: validar no ativo antes de agir.")
    meta = {"severity": severity, "sf_event_types": sorted(g["event_types"]), "modules": sorted(g["modules"]),
            "source_count": len(g["modules"]), "scan_id": scan_id, "scan_target": target, "links": g["links"][:5],
            "source_data": g["sources"][:10], "raw": g["raw_contents"][:5]}
    if g["type"] == "ioc":
        try:
            from .normalization import normalize
            ioc = normalize(g["content"])
            meta.update(indicator=ioc.value, indicator_type=ioc.type)
        except ValueError:
            meta.update(indicator=g["content"], indicator_type=None)
    if g["type"] == "dominio_parecido":
        meta["phishing_words"] = [w for w in RISKY_DOMAIN_WORDS if w in g["content"]][:5]
    return {"id": g["id"], "source": SOURCE, "timestamp": g["timestamp"] or utcnow(), "type": g["type"],
            "content": g["content"], "classification": classification, "evidence": evidence,
            "confidence": confidence, "metadata": meta}


def dedupe(findings: list[dict[str, Any]], existing_ids: Iterable[str]) -> tuple[list[dict], list[dict]]:
    """Separa achados novos dos já conhecidos (por id estável)."""
    known = set(existing_ids)
    seen: set[str] = set()
    new, repeated = [], []
    for f in findings:
        if f["id"] in seen:
            continue
        seen.add(f["id"])
        (repeated if f["id"] in known else new).append(f)
    return new, repeated


def _persist_findings(scan_id: str, target: str, findings: list[dict]) -> dict[str, int]:
    def go(c):
        existing: dict[str, Any] = {}
        ids = [f["id"] for f in findings]
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            existing.update({r["id"]: r for r in c.execute(
                f"SELECT id, data_json FROM spiderfoot_findings WHERE id IN ({','.join('?' * len(chunk))})", chunk)})
        new, repeated = dedupe(findings, existing)
        now = utcnow()
        for f in findings:
            if f["id"] in existing:
                old = json.loads(existing[f["id"]]["data_json"])
                modules = sorted(set(old.get("metadata", {}).get("modules", [])) | set(f["metadata"]["modules"]))
                if len(modules) != len(f["metadata"]["modules"]):
                    cls, conf, sev = classify(f["type"], set(f["metadata"]["sf_event_types"]), set(modules), f["content"])
                    f.update(classification=cls, confidence=conf)
                    f["metadata"].update(modules=modules, source_count=len(modules), severity=sev)
                f["known"] = True
                c.execute("UPDATE spiderfoot_findings SET classification=?, confidence=?, last_seen=?, last_scan_id=?, "
                          "data_json=? WHERE id=?", (f["classification"], f["confidence"], now, scan_id,
                                                     json.dumps(f, ensure_ascii=False), f["id"]))
            else:
                f["known"] = False
                c.execute("INSERT INTO spiderfoot_findings(id,type,content,classification,confidence,target,first_seen,"
                          "last_seen,first_scan_id,last_scan_id,data_json) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                          (f["id"], f["type"], f["content"], f["classification"], f["confidence"], target, now, now,
                           scan_id, scan_id, json.dumps(f, ensure_ascii=False)))
            c.execute("INSERT OR IGNORE INTO spiderfoot_scan_findings(scan_id,finding_id) VALUES (?,?)", (scan_id, f["id"]))
        return {"new": len(new), "known": len(repeated)}
    return _run(go)


def _summary(findings: list[dict]) -> dict[str, Any]:
    by_type: dict[str, int] = {}
    by_class: dict[str, int] = {}
    for f in findings:
        by_type[f["type"]] = by_type.get(f["type"], 0) + 1
        by_class[f["classification"]] = by_class.get(f["classification"], 0) + 1
    return {"total": len(findings), "by_type": by_type, "by_classification": by_class}


def results(scan_id: str, session: requests.Session | None = None, local_only: bool = False) -> dict[str, Any]:
    scan_id = validate_scan_id(scan_id)
    if local_only:
        findings = stored_findings(scan_id)
        if not findings and not _local_scan(scan_id):
            raise LookupError("Escaneamento sem resultados salvos no CTI.")
        return {"scan_id": scan_id, "source": "local", "summary": _summary(findings), "findings": findings}
    st = scan_status(scan_id, session)
    raw = fetch_raw(scan_id, session)
    norm = normalize_events(raw, scan_id, st["target"])
    dedup = _persist_findings(scan_id, st["target"], norm["findings"])
    summary = {**_summary(norm["findings"]), "dedupe": dedup, "ignored": norm["ignored"], "raw_count": norm["raw_count"]}
    _run(lambda c: c.execute("UPDATE spiderfoot_scans SET summary_json=?, updated_at=? WHERE scan_id=?",
                             (json.dumps(summary, ensure_ascii=False), utcnow(), scan_id)))
    _record_run("resultados", True, f"{scan_id}: {summary['total']} achados ({dedup['new']} novos)")
    return {"scan_id": scan_id, "source": "spiderfoot", "scan": st, "summary": summary, "findings": norm["findings"]}


def stored_findings(scan_id: str | None = None, ftype: str | None = None, target: str | None = None,
                    limit: int = 2000) -> list[dict[str, Any]]:
    sql, args = "SELECT f.data_json, f.first_seen, f.imported_json FROM spiderfoot_findings f", []
    where = []
    if scan_id:
        sql += " JOIN spiderfoot_scan_findings s ON s.finding_id=f.id"
        where.append("s.scan_id=?"); args.append(scan_id)
    if ftype:
        where.append("f.type=?"); args.append(ftype)
    if target:
        where.append("(f.target=? OR f.target LIKE ?)"); args += [target, f"%.{target}"]
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY f.last_seen DESC LIMIT ?"; args.append(max(1, min(10000, int(limit))))
    rows = _run(lambda c: c.execute(sql, args).fetchall())
    return [dict(json.loads(r["data_json"]), first_seen=r["first_seen"], imported=json.loads(r["imported_json"] or "{}"))
            for r in rows]


def correlations(scan_id: str, session: requests.Session | None = None) -> dict[str, Any]:
    scan_id = validate_scan_id(scan_id)
    scan_status(scan_id, session)
    rows = request("GET", "/scancorrelations", params={"id": scan_id}, session=session)
    if not isinstance(rows, list):
        raise SpiderFootError("Resposta inesperada do /scancorrelations.")
    out = []
    for r in rows:
        if not (isinstance(r, list) and len(r) >= 8):
            continue
        risk = str(r[3] or "INFO").upper()[:10]
        out.append({"id": str(r[0])[:80], "title": str(r[1])[:300], "rule_id": str(r[2])[:120], "risk": risk,
                    "rule_name": str(r[4])[:200], "description": str(r[5])[:1000],
                    "event_count": int(r[7]) if isinstance(r[7], (int, float)) else None,
                    "classification": "suspeito" if risk in {"HIGH", "MEDIUM"} else "não verificado",
                    "note": "Correlação por regra do SpiderFoot: valide os eventos antes de concluir."})
    by_risk: dict[str, int] = {}
    for c in out:
        by_risk[c["risk"]] = by_risk.get(c["risk"], 0) + 1
    return {"scan_id": scan_id, "count": len(out), "by_risk": by_risk, "correlations": out}


# ============================================================================ importação
def _lookalike_item(term: str, f: dict[str, Any], official: list[str], known: set[str], baseline: bool) -> dict[str, Any]:
    from . import social
    domain = f["content"]
    ident = f"site|SpiderFoot|{domain}"
    item = {"id": hashlib.sha256(ident.encode()).hexdigest()[:24], "kind": "site", "platform": PLATFORM_LABEL,
            "handle": domain, "name": domain, "text": "; ".join(f["evidence"][:2])[:500], "link": f"https://{domain}",
            "created_at": f["timestamp"], "term": term, "spiderfoot_finding_id": f["id"],
            "classification": f["classification"], "confidence": f["confidence"]}
    item["official"] = social.is_official(item, official)
    item["new"] = (not baseline) and item["id"] not in known
    item["recent"] = False
    flags = []
    words = f["metadata"].get("phishing_words") or []
    if item["official"]:
        flags.append("oficial")
        severity = "informativo"
    else:
        flags.append("possível imitação")
        if words:
            flags.append("palavras de phishing: " + ", ".join(words[:3]))
        if item["new"]:
            flags.append("novo")
        severity = "alto" if (words or item["new"]) else "médio"
    item.update(flags=flags, severity=severity, impersonation=not item["official"])
    return item


def _import_lookalikes(term: str, findings: list[dict]) -> dict[str, Any]:
    from . import social
    official = [o["value"] for o in social.list_official(term)]
    ctx, conn = social._conn()
    try:
        rows = conn.execute("SELECT id, platform, data_json FROM social_items WHERE term=? AND kind='site'", (term,)).fetchall()
    finally:
        ctx.__exit__(None, None, None)
    own = {r["id"] for r in rows if r["platform"] == PLATFORM_LABEL}
    other_hosts = {}
    for r in rows:
        if r["platform"] != PLATFORM_LABEL:
            other_hosts[str(json.loads(r["data_json"]).get("handle") or "").lower()] = r["platform"]
    baseline = not own
    stats = {"term": term, "baseline": baseline, "imported": 0, "new": 0, "updated": 0, "duplicates": 0, "official": 0,
             "items": []}
    ctx, conn = social._conn()
    try:
        for r in rows:
            if r["platform"] == PLATFORM_LABEL:
                d = json.loads(r["data_json"])
                if d.get("new"):
                    d["new"] = False
                    d["flags"] = [x for x in d.get("flags", []) if x != "novo"]
                    conn.execute("UPDATE social_items SET data_json=? WHERE id=? AND term=?",
                                 (json.dumps(d, ensure_ascii=False), r["id"], term))
        for f in findings:
            item = _lookalike_item(term, f, official, own, baseline)
            if item["handle"] in other_hosts:
                stats["duplicates"] += 1
                continue
            data = json.dumps(item, ensure_ascii=False)
            if item["id"] in own:
                conn.execute("UPDATE social_items SET severity=?, data_json=? WHERE id=? AND term=?",
                             (item["severity"], data, item["id"], term))
                stats["updated"] += 1
            else:
                conn.execute("INSERT INTO social_items(id,term,kind,platform,first_seen,severity,data_json) VALUES (?,?,?,?,?,?,?)",
                             (item["id"], term, "site", PLATFORM_LABEL, utcnow(), item["severity"], data))
                stats["imported"] += 1
                stats["new"] += int(item["new"])
            stats["official"] += int(item["official"])
            stats["items"].append(item)
    finally:
        ctx.__exit__(None, None, None)
    return stats


def _import_iocs(findings: list[dict], scan_id: str) -> dict[str, int]:
    imported = duplicates = skipped = 0
    for f in findings:
        meta = f["metadata"]
        if not meta.get("indicator_type") or f["classification"] not in {"confirmado", "suspeito"}:
            skipped += 1
            continue
        marker = f'"sf_finding_id": "{f["id"]}"'
        exists = _run(lambda c: c.execute("SELECT 1 FROM investigations WHERE indicator=? AND evidence_json LIKE ?",
                                          (meta["indicator"], f"%{marker}%")).fetchone())
        if exists:
            duplicates += 1
            continue
        score, verdict = (75, "alto") if f["classification"] == "confirmado" else (50, "médio")
        summary = (f"{meta['indicator_type']} {meta['indicator']}: {f['classification']} pelo SpiderFoot "
                   f"({meta['source_count']} fonte(s): {', '.join(meta['modules'])}). "
                   "Sinal para investigação; valide antes de bloquear.")
        save_investigation(meta["indicator"], meta["indicator_type"], score, verdict, summary,
                           {"spiderfoot": {"sf_finding_id": f["id"], "scan_id": scan_id, "classification": f["classification"],
                                           "confidence": f["confidence"], "modules": meta["modules"],
                                           "event_types": meta["sf_event_types"], "evidence": f["evidence"]}})
        imported += 1
    return {"imported": imported, "duplicates": duplicates, "skipped": skipped}


def import_scan(scan_id: str, term: str | None = None, partial: bool = False,
                session: requests.Session | None = None) -> dict[str, Any]:
    """Importa achados normalizados para marca (domínios parecidos), postura externa e histórico (IOCs)."""
    scan_id = validate_scan_id(scan_id)
    st = scan_status(scan_id, session)
    if st["status"].upper() in RUNNING_STATUSES and not partial:
        raise SpiderFootConflict(f"Escaneamento em andamento ({st['status']}). Aguarde terminar ou use partial=true.")
    res = results(scan_id, session)
    target = st["target"]
    try:
        domain = normalize_domain(target)
    except ValueError:
        domain = target
    local = _local_scan(scan_id)
    term = _validate_term(term or (local or {}).get("term"), domain)
    findings = res["findings"]
    lookalikes = [f for f in findings if f["type"] == "dominio_parecido"]
    posture = [f for f in findings if f["type"] in {"ativo_exposto", "vulnerabilidade"}]
    iocs = [f for f in findings if f["type"] == "ioc"]
    brand = _import_lookalikes(term, lookalikes)
    ioc_stats = _import_iocs(iocs, scan_id)
    now = utcnow()

    destinations = {"dominio_parecido": "marca", "ativo_exposto": "postura", "vulnerabilidade": "postura", "ioc": "historico"}

    def mark(c):
        for f in findings:
            dest = destinations.get(f["type"])
            if dest:
                c.execute("UPDATE spiderfoot_findings SET imported_json=? WHERE id=?",
                          (json.dumps({"destino": dest, "at": now, "scan_id": scan_id, "term": term}), f["id"]))
        if local:
            c.execute("UPDATE spiderfoot_scans SET imported_at=?, term=?, updated_at=? WHERE scan_id=?",
                      (now, term, now, scan_id))
        else:
            c.execute("INSERT OR IGNORE INTO spiderfoot_scans(scan_id,name,target,term,profile,modules_json,status,origin,"
                      "created_at,updated_at,imported_at,summary_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                      (scan_id, st["name"], domain, term, "desconhecido", "[]", st["status"], "spiderfoot", now, now, now,
                       json.dumps(res["summary"], ensure_ascii=False)))
    _run(mark)
    out = {"scan_id": scan_id, "target": domain, "term": term, "status": st["status"], "partial": bool(partial),
           "imported_at": now, "summary": res["summary"],
           "brand": {k: v for k, v in brand.items() if k != "items"},
           "posture": {"assets": sum(1 for f in posture if f["type"] == "ativo_exposto"),
                       "vulnerabilities": sum(1 for f in posture if f["type"] == "vulnerabilidade"), "domain": domain},
           "investigations": ioc_stats,
           "lookalikes": brand["items"]}
    _record_run("importação", True, f"{scan_id}: {brand['imported']} domínios parecidos novos e {brand['updated']} atualizados, "
                                    f"{ioc_stats['imported']} IOCs, {len(posture)} itens de postura")
    return out


def lookalikes(term: str | None = None, limit: int = 1000) -> list[dict[str, Any]]:
    from . import social
    items = [i for i in social.history(term, "site", limit) if i.get("platform") == PLATFORM_LABEL]
    order = {"alto": 0, "médio": 1, "baixo": 2, "informativo": 3}
    items.sort(key=lambda i: (order.get(i.get("severity"), 9), not i.get("new"), i.get("handle") or ""))
    return items


def posture_context(domain: str) -> dict[str, Any]:
    """Ativos expostos e vulnerabilidades observados pelo SpiderFoot para complementar a postura externa."""
    domain = normalize_domain(domain)
    assets = stored_findings(ftype="ativo_exposto", target=domain)
    vulns = stored_findings(ftype="vulnerabilidade", target=domain)
    return {"domain": domain, "assets": assets, "vulnerabilities": vulns,
            "count": {"assets": len(assets), "vulnerabilities": len(vulns)},
            "note": "Contexto complementar do SpiderFoot. Não altera o score próprio da postura externa; "
                    "todo item precisa ser validado no ativo."}


# ============================================================================ escopo autorizado (domínios, IPs e CIDRs)
def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def normalize_target(value: str) -> str:
    """Domínio ou endereço IP (alvos do perfil ativo)."""
    v = str(value or "").strip().lower()
    if v.startswith(("http://", "https://")):
        v = (urlsplit(v).hostname or "").lower()
    try:
        ip = ipaddress.ip_address(v.strip("[]"))
    except ValueError:
        return normalize_domain(v)
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        raise ValueError("Endereço IP não permitido como alvo.")
    return ip.compressed


def parse_scope_value(value: str, confirm_large: bool = False, confirm_large_again: bool = False) -> tuple[str, str, bool]:
    """(valor normalizado, tipo, faixa grande confirmada). Faixas maiores que /22 (IPv4) ou /118 (IPv6)
    exigem dupla confirmação do administrador; maiores que /16 ou /108 são sempre recusadas."""
    v = str(value or "").strip().lower()
    if "/" in v:
        try:
            net = ipaddress.ip_network(v, strict=False)
        except ValueError as exc:
            raise ValueError("CIDR inválido (ex.: 203.0.113.0/24).") from exc
        hard, soft = (16, 22) if net.version == 4 else (108, 118)
        if net.prefixlen < hard or net.is_loopback or net.is_multicast or net.is_link_local or net.is_unspecified:
            raise ValueError(f"Faixa {net.with_prefixlen} recusada: grande demais ou reservada (máximo /{hard}).")
        large = net.prefixlen < soft
        if large and not (confirm_large and confirm_large_again):
            raise ValueError(f"Faixa {net.with_prefixlen} maior que /{soft}: confirme duas vezes que toda a faixa pertence "
                             "à sua organização (confirm_large e confirm_large_again).")
        return net.with_prefixlen, "cidr", large
    if _is_ip(v.strip("[]")):
        return normalize_target(v), "ip", False
    return normalize_domain(v), "domain", False


def _clean_txt(v: Any, n: int) -> str:
    return re.sub(r"[\x00-\x1f]", "", str(v or "")).strip()[:n]


def _valid_date(v: Any) -> str | None:
    v = str(v or "").strip()
    if not v:
        return None
    try:
        return datetime.strptime(v[:10], "%Y-%m-%d").date().isoformat()
    except ValueError as exc:
        raise ValueError("Validade da autorização inválida (use AAAA-MM-DD).") from exc


def authorization_state(row: dict[str, Any] | None) -> tuple[str, str]:
    if not row:
        return "ausente", "alvo fora do escopo autorizado"
    if not (row.get("responsible") and row.get("reference") and row.get("valid_until")):
        return "ausente", f"registre a comprovação de autorização de {row['domain']} (responsável, referência e validade)"
    if row["valid_until"] < datetime.now(timezone.utc).date().isoformat():
        return "vencida", f"autorização de {row['domain']} vencida em {row['valid_until']}"
    return "valida", "autorização válida"


def list_scope() -> list[dict[str, Any]]:
    rows = _run(lambda c: [dict(r) for r in c.execute(
        "SELECT domain, kind, note, responsible, reference, valid_until, created_by, large_confirmed, created_at "
        "FROM spiderfoot_scope ORDER BY kind, domain")])
    for r in rows:
        r["authorization"] = authorization_state(r)[0]
    return rows


def add_scope(domain: str, note: str = "", responsible: str = "", reference: str = "", valid_until: str | None = None,
              confirm_large: bool = False, confirm_large_again: bool = False, actor: str | None = None) -> dict[str, Any]:
    value, kind, large = parse_scope_value(domain, confirm_large, confirm_large_again)
    note, responsible, reference = _clean_txt(note, 300), _clean_txt(responsible, 120), _clean_txt(reference, 200)
    valid = _valid_date(valid_until)
    if valid and valid < datetime.now(timezone.utc).date().isoformat():
        raise ValueError("A validade da autorização já passou.")

    def go(c):
        if c.execute("SELECT 1 FROM spiderfoot_scope WHERE domain=?", (value,)).fetchone():
            raise SpiderFootConflict(f"{value} já está no escopo autorizado.")
        if c.execute("SELECT COUNT(*) FROM spiderfoot_scope").fetchone()[0] >= 200:
            raise ValueError("Limite de 200 itens no escopo autorizado.")
        c.execute("INSERT INTO spiderfoot_scope(domain,note,created_at,kind,responsible,reference,valid_until,created_by,large_confirmed) "
                  "VALUES (?,?,?,?,?,?,?,?,?)", (value, note, utcnow(), kind, responsible, reference, valid, actor, int(large)))
    _run(go)
    audit("escopo: inclusão", value, "ok", f"{kind}; responsável {responsible or '—'}; validade {valid or '—'}"
          + ("; faixa grande confirmada 2x" if large else ""), actor, reference)
    return {"domain": value, "kind": kind, "note": note, "added": True, "responsible": responsible, "reference": reference,
            "valid_until": valid, "authorization": authorization_state({"domain": value, "responsible": responsible,
                                                                         "reference": reference, "valid_until": valid})[0]}


def update_scope(domain: str, responsible: str, reference: str, valid_until: str, note: str | None = None,
                 actor: str | None = None) -> dict[str, Any]:
    value = parse_scope_value(domain, True, True)[0]
    responsible, reference, valid = _clean_txt(responsible, 120), _clean_txt(reference, 200), _valid_date(valid_until)
    if not (responsible and reference and valid):
        raise ValueError("Informe responsável, referência do documento/chamado e validade.")
    n = _run(lambda c: c.execute("UPDATE spiderfoot_scope SET responsible=?, reference=?, valid_until=?, note=COALESCE(?, note) "
                                 "WHERE domain=?", (responsible, reference, valid, _clean_txt(note, 300) if note is not None else None,
                                                    value)).rowcount)
    if not n:
        raise LookupError(f"{value} não está no escopo autorizado.")
    audit("escopo: autorização", value, "ok", f"responsável {responsible}; validade {valid}", actor, reference)
    return next(r for r in list_scope() if r["domain"] == value)


def remove_scope(domain: str, actor: str | None = None) -> dict[str, Any]:
    value = parse_scope_value(domain, True, True)[0]
    n = _run(lambda c: c.execute("DELETE FROM spiderfoot_scope WHERE domain=?", (value,)).rowcount)
    if not n:
        raise LookupError(f"{value} não está no escopo autorizado.")
    audit("escopo: remoção", value, "ok", "", actor)
    return {"domain": value, "removed": True}


def scope_match(target: str) -> dict[str, Any] | None:
    """Item do escopo que cobre o alvo (domínio/subdomínio, IP exato ou IP dentro de CIDR)."""
    try:
        t = normalize_target(target)
    except ValueError:
        return None
    rows = list_scope()
    if _is_ip(t):
        ip = ipaddress.ip_address(t)
        for r in rows:
            if r["kind"] == "ip" and r["domain"] == t:
                return r
        for r in rows:
            if r["kind"] == "cidr" and ip in ipaddress.ip_network(r["domain"]):
                return r
        return None
    best = [r for r in rows if r["kind"] == "domain" and (t == r["domain"] or t.endswith("." + r["domain"]))]
    return max(best, key=lambda r: len(r["domain"])) if best else None


def in_scope(domain: str) -> bool:
    return scope_match(domain) is not None


# ============================================================================ janela de execução e auditoria
def active_window() -> str:
    return os.getenv("CTI_ACTIVE_WINDOW", "").strip()


def in_window(now: datetime | None = None) -> bool:
    """CTI_ACTIVE_WINDOW="22:00-06:00" (horário local do servidor); vazio = sem restrição."""
    w = active_window()
    m = re.fullmatch(r"(\d{1,2}):(\d{2})-(\d{1,2}):(\d{2})", w)
    if not m:
        return True
    now = now or datetime.now()
    a, b, cur = int(m[1]) * 60 + int(m[2]), int(m[3]) * 60 + int(m[4]), now.hour * 60 + now.minute
    return a <= cur < b if a <= b else (cur >= a or cur < b)


def audit(action: str, target: str | None, outcome: str, detail: str = "", actor: str | None = None,
          authorization_ref: str | None = None, modules: list[str] | None = None) -> None:
    _run(lambda c: c.execute("INSERT INTO active_audit(created_at,actor,action,target,authorization_ref,modules,outcome,detail) "
                             "VALUES (?,?,?,?,?,?,?,?)", (utcnow(), (actor or "")[:64] or None, action[:80], (target or "")[:300],
                                                          (authorization_ref or "")[:200], ",".join(modules or [])[:1000],
                                                          outcome[:30], str(detail)[:1000])))


def list_audit(limit: int = 300) -> list[dict[str, Any]]:
    return _run(lambda c: [dict(r) for r in c.execute("SELECT * FROM active_audit ORDER BY id DESC LIMIT ?",
                                                      (max(1, min(5000, int(limit))),))])
