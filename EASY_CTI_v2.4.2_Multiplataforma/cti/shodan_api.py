"""Shodan REST API paga (https://api.shodan.io) — v2.3.0. Somente consultas PASSIVAS a dados já indexados.

* Chave no cofre (``SHODAN_API_KEY``), enviada como parâmetro ``key`` — nunca registrada em logs, erros ou auditoria.
* Sem chave (ou com a opção desligada), o CTI continua usando o Shodan InternetDB gratuito.
* Endpoints usados: ``/api-info``, ``/shodan/host/{ip}``, ``/shodan/host/count``, ``/shodan/host/search``,
  ``/dns/domain/{domain}``, ``/dns/resolve``, ``/dns/reverse`` e ``/shodan/alert`` (Shodan Monitor).
* **Não** usamos ``/shodan/scan`` (varredura sob demanda): ela dispara varredura ativa feita pelo Shodan contra o alvo e
  consome créditos de varredura — fora do modelo passivo deste conector (ver docs/SHODAN.md).
* Créditos: busca com filtro ou além da 1ª página e ``/dns/domain`` consomem créditos de consulta; o CTI aplica um limite
  diário local (``CTI_SHODAN_MAX_QUERY_CREDITS_PER_DAY``) e pede confirmação antes de páginas além da primeira.
* v2.4.0 — **Shodan Exploits API** (``https://exploits.shodan.io/api/search`` e ``/count``, mesma chave): só METADADOS de
  exploits públicos por CVE (fonte, id, data, descrição curta, link). O campo ``code`` da resposta é descartado no parser:
  o CTI nunca baixa, guarda nem exibe código de exploit. Cada busca é contada como 1 crédito de consulta no limite
  local (estimativa conservadora — conferir no seu plano). Resultados em cache (``shodan_cache``).
* v2.4.0 — **Honeyscore** (``/labs/honeyscore/{ip}``): probabilidade 0–1 de o IP ser um honeypot. Acima do limite
  (``CTI_SHODAN_HONEYPOT_THRESHOLD``, padrão 0,5) a análise mostra "possível honeypot" — nunca confirmado e nunca usado
  como sinal de malícia.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any, Iterable

import requests

from .config import settings

BASE = "https://api.shodan.io"
SECRET = "SHODAN_API_KEY"
MIN_INTERVAL = 1.0  # ~1 requisição por segundo
MAX_BYTES = 10 * 1024 * 1024
SESSION_FACTORY = requests.Session
_lock = threading.Lock()
_state: dict[str, Any] = {"last": 0.0, "last_error": None, "last_run": None}
_sleep = time.sleep
EXPLOITS_BASE = "https://exploits.shodan.io/api"
SCHEMA = """
CREATE TABLE IF NOT EXISTS shodan_cache (key TEXT PRIMARY KEY, kind TEXT NOT NULL, subject TEXT NOT NULL, fetched_at TEXT NOT NULL,
 score REAL, exploit_count INTEGER, sources_json TEXT NOT NULL DEFAULT '[]', payload_json TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS shodan_usage (day TEXT PRIMARY KEY, query_credits INTEGER NOT NULL DEFAULT 0, requests INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS shodan_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""
FORBIDDEN_PATHS = ("/shodan/scan",)


class ShodanError(Exception):
    status = 502


class NotConfigured(ShodanError):
    status = 409


class InvalidKey(ShodanError):
    status = 400


class NoCredits(ShodanError):
    status = 402


class PlanForbidden(ShodanError):
    status = 403


class RateLimited(ShodanError):
    status = 429


class CreditGuard(ShodanError):
    status = 409


class ConfirmRequired(ShodanError):
    status = 409


class OutOfScope(ShodanError):
    status = 403


class NotFound(ShodanError):
    status = 404


# ----------------------------------------------------------------------------- configuração e estado
def _run(fn):
    from .db import connection
    with connection() as c:
        c.executescript(SCHEMA)
        return fn(c)


def _key() -> str:
    from .vault import get_runtime_secret
    return get_runtime_secret(SECRET) or ""


def _int_env(name: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(os.getenv(name, str(default)))))
    except ValueError:
        return default


def get_settings() -> dict[str, Any]:
    rows = _run(lambda c: {r[0]: r[1] for r in c.execute("SELECT key, value FROM shodan_settings")})
    env_use = os.getenv("CTI_SHODAN_USE_API", "true").strip().lower() not in {"0", "false", "no", "off"}
    return {"use_api": rows.get("use_api", "1" if env_use else "0") == "1",
            "max_query_credits_per_day": int(rows.get("max_query_credits_per_day") or _int_env("CTI_SHODAN_MAX_QUERY_CREDITS_PER_DAY", 20, 0, 100000)),
            "scan_budget": int(rows.get("scan_budget") or _int_env("CTI_SHODAN_SCAN_QUERY_CREDITS", 2, 0, 1000)),
            "max_hosts_per_scan": _int_env("CTI_SHODAN_MAX_HOSTS_PER_SCAN", 50, 1, 1000)}


def save_settings(values: dict[str, Any]) -> dict[str, Any]:
    clean = {}
    if "use_api" in values:
        clean["use_api"] = "1" if values["use_api"] else "0"
    for k, hi in (("max_query_credits_per_day", 100000), ("scan_budget", 1000)):
        if values.get(k) is not None:
            v = int(values[k])
            if not 0 <= v <= hi:
                raise ValueError(f"{k} fora do intervalo 0–{hi}.")
            clean[k] = str(v)
    _run(lambda c: c.executemany("INSERT INTO shodan_settings(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                                 list(clean.items())))
    return get_settings()


def usable() -> bool:
    """API paga disponível: consultas externas ligadas, opção ligada e chave no cofre (liberado)."""
    return bool(settings().external_lookups and get_settings()["use_api"] and _key())


def _today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def usage_today() -> dict[str, int]:
    row = _run(lambda c: c.execute("SELECT query_credits, requests FROM shodan_usage WHERE day=?", (_today(),)).fetchone())
    return {"query_credits": int(row[0]) if row else 0, "requests": int(row[1]) if row else 0}


def _charge(credits: int) -> None:
    _run(lambda c: c.execute("INSERT INTO shodan_usage(day,query_credits,requests) VALUES (?,?,1) ON CONFLICT(day) DO UPDATE SET "
                             "query_credits=query_credits+excluded.query_credits, requests=requests+1", (_today(), int(credits))))


def _guard(credits: int) -> None:
    if credits <= 0:
        return
    lim = get_settings()["max_query_credits_per_day"]
    used = usage_today()["query_credits"]
    if used + credits > lim:
        raise CreditGuard(f"Limite diário local de créditos de consulta do Shodan atingido ({used}/{lim}). "
                          "Ajuste CTI_SHODAN_MAX_QUERY_CREDITS_PER_DAY ou a configuração no card do Shodan.")


def redact(text: Any, key: str | None = None) -> str:
    """Remove a chave de qualquer texto (URL com ?key=, a própria chave)."""
    s = str(text or "")
    s = re.sub(r"([?&]key=)[^&\s'\"]+", r"\1***", s)
    k = key if key is not None else _key()
    if k:
        s = s.replace(k, "***")
    return s


# ----------------------------------------------------------------------------- HTTP
def _request(method: str, path: str, params: dict | None = None, json_body: Any = None, credits: int = 0,
             session=None, key: str | None = None, base: str | None = None) -> Any:
    if any(path.startswith(p) for p in FORBIDDEN_PATHS):
        raise PermissionError("Varredura sob demanda do Shodan (/shodan/scan) não é usada pelo CTI.")
    if not settings().external_lookups:
        raise NotConfigured("Consultas externas desativadas (CTI_EXTERNAL_LOOKUPS=false).")
    k = key if key is not None else _key()
    if not k:
        raise NotConfigured("Chave da API do Shodan não cadastrada no cofre (SHODAN_API_KEY) ou cofre bloqueado.")
    _guard(credits)
    with _lock:
        wait = MIN_INTERVAL - (time.time() - _state["last"])
        if wait > 0:
            _sleep(wait)
        _state["last"] = time.time()
    sess = session or SESSION_FACTORY()
    q = dict(params or {})
    q["key"] = k
    try:
        resp = sess.request(method, (base or BASE) + path, params=q, json=json_body, timeout=settings().request_timeout,
                            allow_redirects=False, headers={"Accept": "application/json", "User-Agent": "CTI/2.4"})
    except requests.Timeout as exc:
        _note(False, path, "tempo limite")
        raise ShodanError("Tempo limite ao consultar o Shodan.") from None
    except requests.RequestException as exc:
        _note(False, path, type(exc).__name__)
        raise ShodanError(f"Falha de conexão com o Shodan ({type(exc).__name__}).") from None
    code = int(getattr(resp, "status_code", 0) or 0)
    raw = b"".join(resp.iter_content(65536)) if hasattr(resp, "iter_content") else (resp.content or b"")
    if len(raw) > MAX_BYTES:
        raise ShodanError("Resposta do Shodan maior que o limite (10 MB).")
    try:
        data = json.loads(raw.decode("utf-8")) if raw else {}
    except ValueError:
        data = None
    if code >= 400 or data is None:
        msg = (data or {}).get("error") if isinstance(data, dict) else None
        exc_cls, text = {
            401: (InvalidKey, "Chave da API do Shodan inválida."),
            402: (NoCredits, "Sem créditos de consulta suficientes no plano Shodan."),
            403: (PlanForbidden, "O plano Shodan atual não permite este recurso."),
            404: (NotFound, "Sem informações no Shodan para este alvo."),
            429: (RateLimited, "Limite de requisições do Shodan atingido; tente novamente em instantes."),
        }.get(code, (ShodanError, f"Resposta inesperada do Shodan (HTTP {code})."))
        if code == 403 and msg and "credit" in str(msg).lower():
            exc_cls, text = NoCredits, "Sem créditos de consulta suficientes no plano Shodan."
        _note(False, path, f"HTTP {code}")
        raise exc_cls(text + (f" Detalhe: {redact(msg, k)[:160]}" if msg and code not in (401,) else ""))
    if credits:
        _charge(credits)
    else:
        _charge(0)
    _note(True, path, "ok")
    return data


def _note(ok: bool, path: str, detail: str) -> None:
    clean = re.sub(r"/shodan/host/[^/?]+", "/shodan/host/{ip}", path)
    clean = re.sub(r"/dns/domain/[^/?]+", "/dns/domain/{domínio}", clean)
    clean = re.sub(r"/labs/honeyscore/[^/?]+", "/labs/honeyscore/{ip}", clean)
    with _lock:
        _state["last_run"] = {"at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "ok": ok, "path": clean, "detail": detail}
        if not ok:
            _state["last_error"] = _state["last_run"]


# ----------------------------------------------------------------------------- parsers tolerantes
def _s(v: Any, n: int = 300) -> str | None:
    if v in (None, ""):
        return None
    return str(v)[:n]


def parse_api_info(d: dict[str, Any]) -> dict[str, Any]:
    return {"plan": _s(d.get("plan"), 60), "query_credits": d.get("query_credits"), "scan_credits": d.get("scan_credits"),
            "monitored_ips": d.get("monitored_ips"), "unlocked": d.get("unlocked"), "unlocked_left": d.get("unlocked_left"),
            "usage_limits": d.get("usage_limits") if isinstance(d.get("usage_limits"), dict) else None}


def _vulns(v: Any) -> list[str]:
    if isinstance(v, dict):
        items = list(v.keys())
    elif isinstance(v, list):
        items = v
    else:
        items = []
    return sorted({str(x).upper() for x in items if re.fullmatch(r"(?i)CVE-\d{4}-\d{4,}", str(x))})


def _cpe_vendor_product(cpes: Iterable[str]) -> str | None:
    for c in cpes or []:
        m = re.match(r"cpe:(?:2\.3:|/)a:([^:]+):([^:]+)", str(c))
        if m:
            return f"{m.group(1)}:{m.group(2)}"
    return None


def parse_host(d: dict[str, Any]) -> dict[str, Any]:
    """Resposta de /shodan/host/{ip} → modelo compacto (campos ausentes viram None)."""
    services = []
    for s in (d.get("data") or [])[:200]:
        if not isinstance(s, dict):
            continue
        http = s.get("http") if isinstance(s.get("http"), dict) else {}
        ssl = s.get("ssl") if isinstance(s.get("ssl"), dict) else {}
        cert = ssl.get("cert") if isinstance(ssl.get("cert"), dict) else {}
        cpes = s.get("cpe23") or s.get("cpe") or []
        cpes = cpes if isinstance(cpes, list) else [cpes]
        services.append({
            "port": s.get("port"), "transport": _s(s.get("transport"), 8) or "tcp", "product": _s(s.get("product"), 120),
            "version": _s(s.get("version"), 60), "cpe": [str(c)[:120] for c in cpes][:6], "module": _s((s.get("_shodan") or {}).get("module"), 40),
            "http_title": _s(http.get("title"), 200), "http_server": _s(http.get("server"), 160),
            "ssl": {"subject_cn": _s((cert.get("subject") or {}).get("CN"), 200), "issuer_cn": _s((cert.get("issuer") or {}).get("CN"), 200),
                    "expires": _s(cert.get("expires"), 40), "expired": cert.get("expired"), "versions": (ssl.get("versions") or [])[:8]} if cert else None,
            "timestamp": _s(s.get("timestamp"), 40), "vulns": _vulns(s.get("vulns")), "hostnames": [str(h)[:200] for h in (s.get("hostnames") or [])][:20],
        })
    vulns = sorted(set(_vulns(d.get("vulns"))) | {v for s in services for v in s["vulns"]})
    return {"ip": _s(d.get("ip_str") or d.get("ip"), 64), "org": _s(d.get("org"), 200), "isp": _s(d.get("isp"), 200), "asn": _s(d.get("asn"), 20),
            "hostnames": [str(h)[:200] for h in (d.get("hostnames") or [])][:50], "domains": [str(h)[:200] for h in (d.get("domains") or [])][:50],
            "country": _s(d.get("country_name") or d.get("country_code"), 80), "city": _s(d.get("city"), 80),
            "last_update": _s(d.get("last_update"), 40), "os": _s(d.get("os"), 80), "tags": [str(t)[:40] for t in (d.get("tags") or [])][:20],
            "ports": sorted({int(p) for p in (d.get("ports") or [s["port"] for s in services if s["port"]]) if str(p).isdigit()}),
            "vulns": vulns, "services": services, "source": "Shodan API"}


# ----------------------------------------------------------------------------- operações
def search_cost(query: str, page: int = 1) -> int:
    """Créditos de consulta estimados (documentação do Shodan: filtro na busca ou página além da 1ª = 1 crédito)."""
    return 1 if (page > 1 or ":" in (query or "")) else 0


def api_info(session=None, key: str | None = None) -> dict[str, Any]:
    return parse_api_info(_request("GET", "/api-info", session=session, key=key))


def test_connection(key: str | None = None, session=None) -> dict[str, Any]:
    t0 = time.time()
    info = api_info(session=session, key=key)
    return {"ok": True, "latency_ms": round((time.time() - t0) * 1000), **info,
            "message": f"Shodan respondeu: plano {info.get('plan') or '—'}, {info.get('query_credits')} créditos de consulta, "
                       f"{info.get('scan_credits')} de varredura."}


def _ip(value: str) -> str:
    try:
        return ipaddress.ip_address(str(value).strip()).compressed
    except ValueError:
        raise ValueError("Endereço IP inválido.") from None


def host(ip: str, history: bool = False, minify: bool = False, session=None) -> dict[str, Any]:
    ipn = _ip(ip)
    params = {}
    if history:
        params["history"] = "true"
    if minify:
        params["minify"] = "true"
    out = parse_host(_request("GET", f"/shodan/host/{ipn}", params=params, session=session))
    out["history"] = bool(history)
    return out


def host_compact(ip: str, session=None) -> dict[str, Any]:
    """Formato equivalente ao InternetDB (para a postura externa)."""
    h = host(ip, session=session)
    cpes = sorted({c for s in h["services"] for c in s["cpe"]})
    return {"ip": h["ip"], "ports": h["ports"], "vulns": h["vulns"], "hostnames": h["hostnames"], "cpes": cpes, "tags": h["tags"],
            "source": "Shodan API", "org": h["org"], "last_update": h["last_update"]}


def count(query: str, facets: str | None = None, session=None) -> dict[str, Any]:
    q = str(query or "").strip()
    if not 2 <= len(q) <= 1000:
        raise ValueError("Consulta do Shodan vazia ou longa demais.")
    params = {"query": q}
    if facets:
        params["facets"] = str(facets)[:200]
    d = _request("GET", "/shodan/host/count", params=params, session=session)
    return {"query": q, "total": d.get("total"), "facets": d.get("facets") or {}, "credits": 0}


def search(query: str, facets: str | None = None, page: int = 1, confirm: bool = False, session=None) -> dict[str, Any]:
    q = str(query or "").strip()
    if not 2 <= len(q) <= 1000:
        raise ValueError("Consulta do Shodan vazia ou longa demais.")
    page = max(1, min(100, int(page or 1)))
    cost = search_cost(q, page)
    if page > 1 and not confirm:
        raise ConfirmRequired(f"Página {page} consome {cost} crédito(s) de consulta: confirme para continuar.")
    params = {"query": q, "page": page}
    if facets:
        params["facets"] = str(facets)[:200]
    d = _request("GET", "/shodan/host/search", params=params, credits=cost, session=session)
    matches = []
    for m in (d.get("matches") or [])[:100]:
        if isinstance(m, dict):
            matches.append({"ip": _s(m.get("ip_str"), 64), "port": m.get("port"), "transport": _s(m.get("transport"), 8),
                            "product": _s(m.get("product"), 120), "version": _s(m.get("version"), 60), "org": _s(m.get("org"), 160),
                            "hostnames": (m.get("hostnames") or [])[:5], "vulns": _vulns(m.get("vulns")), "timestamp": _s(m.get("timestamp"), 40)})
    return {"query": q, "page": page, "total": d.get("total"), "credits": cost, "matches": matches, "facets": d.get("facets") or {}}


def _authorized_domain(domain: str) -> str:
    from . import spiderfoot as sf
    dom = sf.normalize_domain(domain)
    row = sf.scope_match(dom)
    if not row or row.get("kind", row.get("type")) in ("ip", "cidr"):
        raise OutOfScope(f"{dom} não está no escopo autorizado (descoberta via Shodan só para domínios raiz autorizados).")
    if sf.authorization_state(row)[0] != "valida":
        raise OutOfScope(f"Autorização de {dom} ausente ou vencida: renove no escopo autorizado.")
    return dom


def dns_domain(domain: str, confirm: bool = True, session=None) -> dict[str, Any]:
    """Subdomínios e registros (consome 1 crédito de consulta por chamada, segundo a documentação do Shodan)."""
    dom = _authorized_domain(domain)
    if not confirm:
        raise ConfirmRequired("A descoberta de subdomínios pelo Shodan consome 1 crédito de consulta: confirme para continuar.")
    d = _request("GET", f"/dns/domain/{dom}", credits=1, session=session)
    records = []
    for r in (d.get("data") or [])[:2000]:
        if isinstance(r, dict):
            sub = str(r.get("subdomain") or "").strip(".").lower()
            records.append({"host": f"{sub}.{dom}" if sub else dom, "type": _s(r.get("type"), 10), "value": _s(r.get("value"), 300),
                            "last_seen": _s(r.get("last_seen"), 40)})
    subs = sorted({f"{s}.{dom}".lower() for s in (d.get("subdomains") or []) if re.fullmatch(r"[a-z0-9_.-]{1,200}", str(s).lower())})
    return {"domain": dom, "subdomains": subs, "records": records, "tags": d.get("tags") or [], "credits": 1}


def dns_resolve(hostnames: list[str], session=None) -> dict[str, Any]:
    names = [h.strip().lower() for h in hostnames if h and h.strip()][:100]
    if not names:
        raise ValueError("Informe ao menos um nome.")
    d = _request("GET", "/dns/resolve", params={"hostnames": ",".join(names)}, session=session)
    return {"resolved": {str(k): v for k, v in (d or {}).items()}}


def dns_reverse(ips: list[str], session=None) -> dict[str, Any]:
    vals = [_ip(i) for i in ips if i and i.strip()][:100]
    if not vals:
        raise ValueError("Informe ao menos um IP.")
    d = _request("GET", "/dns/reverse", params={"ips": ",".join(vals)}, session=session)
    return {"reverse": {str(k): v for k, v in (d or {}).items()}}


# ----------------------------------------------------------------------------- Shodan Monitor (alertas)
def _scope_networks(values: list[str]) -> list[str]:
    from . import spiderfoot as sf
    out = []
    for v in values[:100]:
        v = str(v).strip()
        try:
            net = ipaddress.ip_network(v, strict=False)
        except ValueError:
            raise ValueError(f"{v}: informe IPs ou CIDRs.") from None
        row = sf.scope_match(str(net.network_address)) if net.num_addresses == 1 else None
        if net.num_addresses > 1:
            for s in sf.list_scope():
                try:
                    if s.get("kind", s.get("type")) in ("ip", "cidr") and net.subnet_of(ipaddress.ip_network(s["domain"], strict=False)):
                        row = s
                        break
                except (ValueError, TypeError):
                    continue
        if not row:
            raise OutOfScope(f"{v} não está no escopo autorizado (IPs/CIDRs).")
        if sf.authorization_state(row)[0] != "valida":
            raise OutOfScope(f"Autorização de {v} ausente ou vencida.")
        out.append(net.with_prefixlen if net.num_addresses > 1 else str(net.network_address))
    if not out:
        raise ValueError("Informe ao menos um IP ou CIDR.")
    return out


def list_alerts(session=None) -> dict[str, Any]:
    d = _request("GET", "/shodan/alert/info", session=session)
    rows = d if isinstance(d, list) else d.get("alerts") or []
    return {"alerts": [{"id": _s(a.get("id"), 64), "name": _s(a.get("name"), 200), "ips": ((a.get("filters") or {}).get("ip") or [])[:100],
                        "created": _s(a.get("created"), 40), "expires": a.get("expires"), "expiration": _s(a.get("expiration"), 40),
                        "triggers": sorted((a.get("triggers") or {}).keys())} for a in rows if isinstance(a, dict)]}


def create_alert(name: str, ips: list[str], expires: int = 0, actor: str | None = None, session=None) -> dict[str, Any]:
    from . import spiderfoot as sf
    nets = _scope_networks(ips)
    nm = re.sub(r"\s+", " ", str(name or "")).strip()[:100] or "CTI — escopo autorizado"
    d = _request("POST", "/shodan/alert", json_body={"name": nm, "filters": {"ip": nets}, "expires": max(0, int(expires))}, session=session)
    sf.audit("shodan: criar alerta", ",".join(nets)[:300], "ok", f"alerta {d.get('id')} ({nm})", actor)
    return {"id": _s(d.get("id"), 64), "name": nm, "ips": nets}


def delete_alert(alert_id: str, actor: str | None = None, session=None) -> dict[str, Any]:
    from . import spiderfoot as sf
    aid = str(alert_id or "")
    if not re.fullmatch(r"[A-Za-z0-9]{4,64}", aid):
        raise ValueError("Identificador de alerta inválido.")
    _request("DELETE", f"/shodan/alert/{aid}", session=session)
    sf.audit("shodan: remover alerta", None, "ok", f"alerta {aid}", actor)
    return {"deleted": aid}


def alert_triggers(session=None) -> dict[str, Any]:
    d = _request("GET", "/shodan/alert/triggers", session=session)
    rows = d if isinstance(d, list) else []
    return {"triggers": [{"name": _s(t.get("name"), 60), "description": _s(t.get("description"), 300), "rule": _s(t.get("rule"), 200)}
                         for t in rows if isinstance(t, dict)]}


# ----------------------------------------------------------------------------- estado para o painel
# ----------------------------------------------------------------------------- v2.4.0: Exploits API e Honeyscore
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
EXPLOIT_LINKS = {
    "exploitdb": "https://www.exploit-db.com/exploits/{id}",
    "metasploit": "https://www.rapid7.com/db/modules/{id}/",
    "packetstorm": "https://packetstormsecurity.com/files/{id}",
}
EXPLOIT_SOURCE_LABELS = {"exploitdb": "ExploitDB", "metasploit": "Metasploit", "github": "GitHub", "packetstorm": "Packet Storm",
                         "cve": "CVE (referência)"}


def _float_env(name: str, default: float, lo: float, hi: float) -> float:
    try:
        return max(lo, min(hi, float(os.getenv(name, str(default)).replace(",", "."))))
    except ValueError:
        return default


def exploit_settings() -> dict[str, Any]:
    return {"credits_per_search": _int_env("CTI_SHODAN_EXPLOIT_CREDITS", 1, 0, 10),
            "cache_hours": _int_env("CTI_SHODAN_EXPLOIT_CACHE_HOURS", 24, 1, 24 * 90),
            "max_cves_per_run": _int_env("CTI_SHODAN_EXPLOIT_MAX_CVES", 10, 0, 200),
            "honeyscore_cache_hours": _int_env("CTI_SHODAN_HONEYSCORE_CACHE_HOURS", 24, 1, 24 * 90),
            "honeypot_threshold": _float_env("CTI_SHODAN_HONEYPOT_THRESHOLD", 0.5, 0.0, 1.0)}


def _cache_get(key: str, hours: int) -> dict[str, Any] | None:
    row = _run(lambda c: c.execute("SELECT fetched_at, payload_json FROM shodan_cache WHERE key=?", (key,)).fetchone())
    if not row:
        return None
    try:
        at = datetime.fromisoformat(row[0])
    except ValueError:
        return None
    if (datetime.now(timezone.utc) - at).total_seconds() > hours * 3600:
        return None
    data = json.loads(row[1] or "{}")
    data["cached"] = True
    data["fetched_at"] = row[0]
    return data


def _cache_put(key: str, kind: str, subject: str, payload: dict[str, Any], score: float | None = None,
               count_: int | None = None, sources: list[str] | None = None) -> None:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    _run(lambda c: c.execute(
        "INSERT INTO shodan_cache(key,kind,subject,fetched_at,score,exploit_count,sources_json,payload_json) VALUES (?,?,?,?,?,?,?,?) "
        "ON CONFLICT(key) DO UPDATE SET fetched_at=excluded.fetched_at, score=excluded.score, exploit_count=excluded.exploit_count, "
        "sources_json=excluded.sources_json, payload_json=excluded.payload_json",
        (key, kind, subject, now, score, count_, json.dumps(sources or []), json.dumps(payload, ensure_ascii=False))))


def _exploit_link(source_key: str, ident: str) -> str | None:
    if re.match(r"^https://", ident or ""):
        return ident[:500]
    tpl = EXPLOIT_LINKS.get(source_key)
    if not tpl or not ident or not re.match(r"^[A-Za-z0-9_./-]{1,200}$", ident):
        return None
    return tpl.format(id=ident)


def parse_exploits(d: Any) -> dict[str, Any]:
    """Somente metadados. O campo ``code`` (código do exploit) é descartado aqui e nunca chega ao banco nem à tela."""
    matches = d.get("matches") if isinstance(d, dict) else None
    out = []
    for m in matches if isinstance(matches, list) else []:
        if not isinstance(m, dict):
            continue
        source = _s(m.get("source"), 60) or "desconhecida"
        skey = re.sub(r"[^a-z]", "", source.lower())
        ident = _s(m.get("_id") if m.get("_id") is not None else m.get("id"), 200) or ""
        cves = [c for c in (m.get("cve") or []) if isinstance(c, str) and CVE_RE.match(c.upper())] if isinstance(m.get("cve"), list) else []
        out.append({"source": EXPLOIT_SOURCE_LABELS.get(skey, source), "id": ident, "date": _s(m.get("date"), 40),
                    "title": _s(m.get("description") or m.get("title"), 200), "type": _s(m.get("type"), 40),
                    "platform": _s(m.get("platform"), 60), "port": m.get("port") if isinstance(m.get("port"), int) else None,
                    "cves": [c.upper() for c in cves][:20], "link": _exploit_link(skey, ident), "author": _s(m.get("author"), 120)})
    out.sort(key=lambda e: e.get("date") or "", reverse=True)
    total = d.get("total") if isinstance(d, dict) and isinstance(d.get("total"), int) else len(out)
    sources = sorted({e["source"] for e in out})
    return {"total": total, "available": total > 0, "exploits": out[:25], "sources": sources,
            "note": "Somente metadados (fonte, data e link). O CTI nunca baixa, guarda nem exibe código de exploit."}


def exploits_for_cve(cve: str, session=None, force: bool = False) -> dict[str, Any]:
    cve = (cve or "").strip().upper()
    if not CVE_RE.match(cve):
        raise ValueError("CVE inválida (formato CVE-AAAA-NNNN).")
    cfg = exploit_settings()
    key = f"exploits:{cve}"
    if not force:
        hit = _cache_get(key, cfg["cache_hours"])
        if hit is not None:
            return {"cve": cve, **hit}
    data = _request("GET", "/search", params={"query": f"cve:{cve}"}, credits=cfg["credits_per_search"], session=session,
                    base=EXPLOITS_BASE)
    parsed = parse_exploits(data)
    _cache_put(key, "exploits", cve, parsed, count_=parsed["total"], sources=parsed["sources"])
    return {"cve": cve, **parsed, "cached": False}


def exploits_for_cves(cves: Iterable[str], limit: int | None = None, session=None) -> dict[str, Any]:
    """Consulta várias CVEs respeitando o limite de créditos (resultados em cache não contam). Nunca levanta exceção."""
    cfg = exploit_settings()
    limit = cfg["max_cves_per_run"] if limit is None else limit
    out: dict[str, Any] = {}
    notes: list[str] = []
    fresh = 0
    for cve in list(dict.fromkeys(c.strip().upper() for c in cves if c and CVE_RE.match(c.strip().upper()))):
        hit = _cache_get(f"exploits:{cve}", cfg["cache_hours"])
        if hit is not None:
            out[cve] = {"cve": cve, **hit}
            continue
        if fresh >= limit:
            notes.append(f"Limite de {limit} consulta(s) de exploits por execução atingido (CTI_SHODAN_EXPLOIT_MAX_CVES); demais CVEs sem consulta.")
            break
        try:
            out[cve] = exploits_for_cve(cve, session=session, force=True)
            fresh += 1
        except CreditGuard as exc:
            notes.append(str(exc))
            break
        except NotFound:
            out[cve] = {"cve": cve, "total": 0, "available": False, "exploits": [], "sources": []}
            _cache_put(f"exploits:{cve}", "exploits", cve, out[cve], count_=0)
        except ShodanError as exc:
            notes.append(f"{cve}: {redact(exc)[:160]}")
            if isinstance(exc, (InvalidKey, NoCredits, RateLimited, NotConfigured)):
                break
    return {"results": out, "notes": list(dict.fromkeys(notes))}


def exploit_count(query: str, session=None) -> dict[str, Any]:
    """/count da Exploits API (sem resultados)."""
    data = _request("GET", "/count", params={"query": query[:300], "facets": "source"}, session=session, base=EXPLOITS_BASE)
    facets = (data.get("facets") or {}).get("source") if isinstance(data, dict) else None
    return {"total": data.get("total", 0) if isinstance(data, dict) else 0,
            "sources": [{"source": f.get("value"), "count": f.get("count")} for f in facets or [] if isinstance(f, dict)]}


def honeyscore(ip: str, session=None, force: bool = False) -> dict[str, Any]:
    ip = _ip(ip)
    cfg = exploit_settings()
    key = f"honeyscore:{ip}"
    hit = None if force else _cache_get(key, cfg["honeyscore_cache_hours"])
    if hit is None:
        data = _request("GET", f"/labs/honeyscore/{ip}", session=session)
        try:
            score = float(data if not isinstance(data, dict) else data.get("score"))
        except (TypeError, ValueError):
            raise ShodanError("Resposta inesperada do Honeyscore (esperado número entre 0 e 1).") from None
        score = max(0.0, min(1.0, score))
        _cache_put(key, "honeyscore", ip, {"score": score}, score=score)
        hit = {"score": score, "cached": False}
    thr = cfg["honeypot_threshold"]
    possible = hit["score"] >= thr
    return {"ip": ip, "score": hit["score"], "threshold": thr, "possible_honeypot": possible, "cached": hit.get("cached", False),
            "label": "possível honeypot" if possible else "sem indício de honeypot",
            "note": ("Possível honeypot (Honeyscore do Shodan ≥ limite). NÃO é confirmação nem sinal de malícia: indica que o IP pode "
                     "ser uma armadilha de pesquisa; trate banners/portas deste IP com cautela." if possible else
                     "Honeyscore abaixo do limite configurado. Estimativa estatística do Shodan — não é confirmação.")}


def status() -> dict[str, Any]:
    from .vault import is_unlocked
    s = get_settings()
    with _lock:
        last_run, last_error = _state["last_run"], _state["last_error"]
    key_ok = bool(_key()) if is_unlocked() else None
    mode = "api" if usable() else "internetdb"
    return {"name": "shodan", "mode": mode, "mode_label": "Shodan API (paga)" if mode == "api" else "Shodan InternetDB (gratuito)",
            "key_configured": key_ok, "vault_unlocked": is_unlocked(), "external_lookups": settings().external_lookups,
            "settings": s, "usage_today": usage_today(), "secret_name": SECRET, "base": BASE,
            "last_run": last_run, "last_error": last_error,
            "notes": ["Somente dados já indexados (passivo). /shodan/scan (varredura sob demanda) não é usado.",
                      "Busca com filtro ou além da 1ª página e /dns/domain consomem créditos de consulta; consulta de host e contagem não.",
                      "Sem chave, a análise de IP e a postura usam o InternetDB gratuito.",
                      "Exploits (v2.4.0): só metadados por CVE (fonte, data, link) — nunca código; 1 crédito por busca no limite local; cache.",
                      "Honeyscore (v2.4.0): ≥ limite → “possível honeypot”, nunca confirmado e nunca sinal de malícia."],
            "exploits": exploit_settings()}
