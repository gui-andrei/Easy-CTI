"""Conector ransomware.live (v2.3.0): API PRO (com chave) e API v2 gratuita (padrão sem chave).

Fatos conferidos em ransomware.live (15/12/2026):

* **API PRO** — ``https://api-pro.ransomware.live``: gratuita com chave (cabeçalho ``X-API-KEY``, chave em
  ransomware.live/my), 60 req/min e 500.000 req/mês; HTTP 429 com ``X-RateLimit-*`` e ``Retry-After``.
* **API v2** — ``https://api.ransomware.live/v2``: sem autenticação, destinada a uso pessoal ("not intended
  for corporate or business use") e limite de **1 requisição por minuto por endpoint**.

O CTI é uma ferramenta de uso pessoal: sem chave, usa a v2 (padrão); com a chave PRO gratuita no cofre
(``RANSOMWARE_LIVE_API_KEY``), usa a PRO (mais dados e limites maiores). Se a ferramenta for usada em nome de
uma empresa, valem os termos da API PRO.

Os nomes exatos dos campos JSON da PRO **não foram verificados com uma chave real**: os parsers abaixo
são tolerantes (vários nomes de campo possíveis) e os testes usam respostas SIMULADAS. A validação do
mapeamento com uma chave real está pendente (docs/RANSOMWARE_LIVE.md).

Somente hosts HTTPS fixos são contatados; nomes de grupos e termos são validados e codificados na
URL; endereços .onion são descartados e nunca acessados.
"""
from __future__ import annotations

import json
import math
import os
import re
import threading
import time
from collections import deque
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable
from urllib.parse import quote

import requests

from . import __version__
from .config import settings
from .normalization import normalize

PRO_BASE = "https://api-pro.ransomware.live"
V2_BASE = "https://api.ransomware.live/v2"
SECRET = "RANSOMWARE_LIVE_API_KEY"
PRO_LIMIT_PER_MIN = 60
V2_MIN_INTERVAL = 60
MAX_BYTES = 10 * 1024 * 1024
V2_WARNING = ("API v2 gratuita: uso pessoal, limite de 1 req/min por endpoint e vítimas com atraso; para mais dados e "
              "limites maiores, cadastre a chave gratuita da API PRO (ransomware.live/my) no cofre como RANSOMWARE_LIVE_API_KEY. "
              "Se a ferramenta for usada em nome de uma empresa, valem os termos da API PRO.")
MAPPING_NOTE = ("Mapeamento de campos da API PRO pendente de validação com chave real: parsers tolerantes; "
                "confira docs/RANSOMWARE_LIVE.md.")
CLAIM_NOTE = "Alegação de criminosos publicada em site de vazamento — não confirma comprometimento."
GROUP_RE = re.compile(r"^[a-z0-9][a-z0-9._ -]{0,63}$")
COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
SESSION_FACTORY: Callable[[], Any] = requests.Session

_lock = threading.RLock()
_state: dict[str, Any] = {}
_cache: dict[str, tuple[float, Any]] = {}


class RansomwareLiveError(RuntimeError):
    pass


class RateLimited(RansomwareLiveError):
    def __init__(self, message: str, retry_after: int):
        super().__init__(message)
        self.retry_after = int(retry_after)


class NotConfigured(LookupError):
    pass


class NotAvailable(RansomwareLiveError):
    pass


class AuthRejected(RansomwareLiveError):
    pass


def reset_limits() -> None:
    with _lock:
        _state.clear()
        _state.update({"pro_calls": deque(), "pro_blocked_until": 0.0, "v2_last": {}, "rate": {}, "last_run": None,
                       "last_error": None})
        _cache.clear()


reset_limits()


# ----------------------------------------------------------------------------- configuração
def _countries() -> list[str]:
    raw = os.getenv("CTI_RANSOMWARE_COUNTRIES", "BR,MX")
    out = [c.strip().upper() for c in raw.split(",") if COUNTRY_RE.fullmatch(c.strip().upper())]
    return out or ["BR", "MX"]


def _sectors() -> list[str]:
    return [s.strip()[:60] for s in os.getenv("CTI_RANSOMWARE_SECTORS", "").split(",") if s.strip()][:20]


def _key() -> str:
    from .vault import get_runtime_secret
    return get_runtime_secret(SECRET) or ""


def current_mode() -> tuple[str, str]:
    """('pro'|'v2'|'off', motivo). Com chave no cofre, sempre PRO."""
    if not settings().external_lookups:
        return "off", "Consultas externas desativadas (CTI_EXTERNAL_LOOKUPS=false)."
    pref = os.getenv("CTI_RANSOMWARE_MODE", "auto").strip().lower()
    fallback = os.getenv("CTI_RANSOMWARE_V2_FALLBACK", "true").strip().lower() in {"1", "true", "yes", "on"}
    if pref == "off":
        return "off", "Conector desativado (CTI_RANSOMWARE_MODE=off)."
    key = _key()
    if key and pref in ("auto", "pro"):
        return "pro", "Chave PRO no cofre."
    if pref == "pro":
        return "off", "CTI_RANSOMWARE_MODE=pro, mas a chave RANSOMWARE_LIVE_API_KEY não está no cofre (ou o cofre está bloqueado)."
    if pref == "v2" or fallback:
        return "v2", "Sem chave PRO: usando a API v2 gratuita (padrão para uso pessoal)."
    return "off", "Sem chave PRO e alternativa v2 desativada (CTI_RANSOMWARE_V2_FALLBACK=false)."


def status() -> dict[str, Any]:
    mode, reason = current_mode()
    from .vault import is_unlocked
    with _lock:
        rate = dict(_state["rate"])
        blocked = max(0, math.ceil(_state["pro_blocked_until"] - time.time()))
        last_run, last_error = _state["last_run"], _state["last_error"]
    return {"name": "ransomware.live", "mode": mode, "reason": reason, "secret_name": SECRET,
            "key_configured": bool(_key()) if is_unlocked() else None, "vault_unlocked": is_unlocked(),
            "pro_base": PRO_BASE, "v2_base": V2_BASE, "countries": _countries(), "sectors": _sectors(),
            "warning": V2_WARNING if mode == "v2" else None, "mapping_note": MAPPING_NOTE,
            "limits": {"pro": "60 req/min e 500.000 req/mês (HTTP 429 com Retry-After)",
                       "v2": "1 req/min por endpoint; uso pessoal; vítimas com atraso"},
            "rate": rate, "blocked_for_seconds": blocked, "last_run": last_run, "last_error": last_error,
            "claim_note": CLAIM_NOTE}


# ----------------------------------------------------------------------------- transporte
def _retry_after(value: Any) -> int:
    if value in (None, ""):
        return 60
    try:
        return max(1, min(3600, int(float(str(value)))))
    except ValueError:
        try:
            dt = parsedate_to_datetime(str(value))
            return max(1, min(3600, math.ceil((dt - datetime.now(timezone.utc)).total_seconds())))
        except (TypeError, ValueError):
            return 60


def _note(kind: str, ok: bool, detail: str) -> None:
    item = {"at": datetime.now(timezone.utc).isoformat(), "mode": kind, "ok": ok, "detail": detail[:300]}
    with _lock:
        _state["last_run"] = item
        if not ok:
            _state["last_error"] = item


def _get(kind: str, path: str, params: dict | None = None, session=None, key: str = "", endpoint: str | None = None,
         ttl: int | None = None) -> Any:
    base = PRO_BASE if kind == "pro" else V2_BASE
    url = base + path
    cache_key = url + "?" + json.dumps(params or {}, sort_keys=True)
    ttl = ttl if ttl is not None else (60 if kind == "pro" else V2_MIN_INTERVAL)
    now = time.time()
    with _lock:
        hit = _cache.get(cache_key)
        if hit and now - hit[0] < ttl:
            return hit[1]
        if kind == "v2":
            ep = endpoint or path
            last = _state["v2_last"].get(ep, 0.0)
            if now - last < V2_MIN_INTERVAL:
                wait = math.ceil(V2_MIN_INTERVAL - (now - last))
                raise RateLimited(f"API v2 do ransomware.live: limite de 1 requisição por minuto neste endpoint. "
                                  f"Tente novamente em {wait} s (ou cadastre a chave PRO).", wait)
            _state["v2_last"][ep] = now
        else:
            if _state["pro_blocked_until"] > now:
                wait = math.ceil(_state["pro_blocked_until"] - now)
                raise RateLimited(f"API PRO do ransomware.live pediu para aguardar (HTTP 429). Tente em {wait} s.", wait)
            calls = _state["pro_calls"]
            while calls and now - calls[0] >= 60:
                calls.popleft()
            if len(calls) >= PRO_LIMIT_PER_MIN:
                wait = math.ceil(60 - (now - calls[0]))
                raise RateLimited(f"Limite local de {PRO_LIMIT_PER_MIN} req/min da API PRO atingido. Tente em {wait} s.", wait)
            calls.append(now)
    headers = {"Accept": "application/json", "User-Agent": f"CTI/{__version__} (uso defensivo)"}
    if kind == "pro":
        headers["X-API-KEY"] = key
    session = session or SESSION_FACTORY()
    try:
        resp = session.get(url, params=params, headers=headers, timeout=max(15, settings().request_timeout),
                           allow_redirects=False, stream=True)
    except requests.RequestException as exc:
        _note(kind, False, f"{path}: {type(exc).__name__}")
        raise RansomwareLiveError(f"ransomware.live indisponível ({type(exc).__name__}).") from exc
    rh = {str(k).lower(): v for k, v in (getattr(resp, "headers", None) or {}).items()}
    rate = {k.replace("x-ratelimit-", ""): rh[k] for k in rh if k.startswith("x-ratelimit-")}
    if rate:
        with _lock:
            _state["rate"] = {**rate, "at": datetime.now(timezone.utc).isoformat()}
    code = int(getattr(resp, "status_code", 200))
    if code == 429:
        wait = _retry_after(rh.get("retry-after"))
        with _lock:
            if kind == "pro":
                _state["pro_blocked_until"] = time.time() + wait
            else:
                _state["v2_last"][endpoint or path] = time.time() + wait - V2_MIN_INTERVAL
        _note(kind, False, f"{path}: HTTP 429 (aguardar {wait} s)")
        raise RateLimited(f"ransomware.live respondeu HTTP 429 (limite de requisições). Aguarde {wait} s.", wait)
    if code in (401, 403):
        _note(kind, False, f"{path}: HTTP {code}")
        raise AuthRejected("Chave da API PRO rejeitada pelo ransomware.live (HTTP %d)." % code if kind == "pro"
                           else f"ransomware.live recusou a requisição (HTTP {code}).")
    if code == 404:
        _note(kind, False, f"{path}: HTTP 404")
        raise LookupError("Não encontrado no ransomware.live.")
    if 300 <= code < 400:
        _note(kind, False, f"{path}: redirecionamento recusado")
        raise RansomwareLiveError("ransomware.live respondeu com redirecionamento (recusado por segurança).")
    if code >= 400:
        _note(kind, False, f"{path}: HTTP {code}")
        raise RansomwareLiveError(f"ransomware.live respondeu HTTP {code}.")
    size, chunks = 0, []
    for chunk in resp.iter_content(65536):
        size += len(chunk)
        if size > MAX_BYTES:
            raise RansomwareLiveError("Resposta do ransomware.live excede 10 MB.")
        chunks.append(chunk)
    try:
        data = json.loads(b"".join(chunks).decode("utf-8", "replace") or "null")
    except ValueError as exc:
        _note(kind, False, f"{path}: JSON inválido")
        raise RansomwareLiveError("ransomware.live retornou conteúdo que não é JSON.") from exc
    _note(kind, True, f"{path}: HTTP {code}")
    with _lock:
        _cache[cache_key] = (time.time(), data)
    return data


def _mode_or_raise(require_pro: bool = False) -> tuple[str, str]:
    mode, reason = current_mode()
    if mode == "off":
        if "desativadas" in reason:
            raise PermissionError(reason)
        raise NotConfigured(reason)
    if require_pro and mode != "pro":
        raise NotAvailable("Recurso disponível somente na API PRO (gratuita com chave). Cadastre RANSOMWARE_LIVE_API_KEY no cofre.")
    return mode, _key() if mode == "pro" else ""


def _group_name(name: str) -> str:
    g = re.sub(r"\s+", " ", str(name or "")).strip().lower()
    if not GROUP_RE.fullmatch(g):
        raise ValueError("Nome de grupo inválido (letras minúsculas, números, ponto, hífen, espaço; até 64).")
    return g


def _envelope(mode: str, **data) -> dict[str, Any]:
    return {"mode": mode, "warning": V2_WARNING if mode == "v2" else None, "mapping_note": MAPPING_NOTE,
            "fetched_at": datetime.now(timezone.utc).isoformat(), **data}


# ----------------------------------------------------------------------------- parsers tolerantes
def _rows(data: Any, *keys: str) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        for k in keys + ("data", "results", "items"):
            if isinstance(data.get(k), list):
                return [x for x in data[k] if isinstance(x, dict)]
            if isinstance(data.get(k), dict):
                inner = _rows(data[k], *keys)
                if inner:
                    return inner
    return []


def _first(d: dict[str, Any], *keys: str) -> Any:
    for k in keys:
        v = d.get(k)
        if v not in (None, "", [], {}):
            return v
    return None


def _txt(v: Any, n: int = 300) -> str | None:
    if v is None or isinstance(v, (dict, list)):
        return None
    s = re.sub(r"\s+", " ", str(v)).strip()
    s = re.sub(r"\S+\.onion\S*", "[endereço de site de extorsão removido]", s, flags=re.I)
    return s[:n] or None


def _date(v: Any) -> str | None:
    s = _txt(v, 40)
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace(" ", "T", 1).replace("Z", "+00:00")).date().isoformat()
    except ValueError:
        return s[:10] if re.match(r"\d{4}-\d{2}-\d{2}", s) else None


def _techniques(obj: Any, depth: int = 0) -> list[str]:
    """IDs de técnicas ATT&CK declarados em campos de TTP/MITRE do perfil do grupo."""
    found: list[str] = []
    if depth > 4:
        return found
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if any(w in kl for w in ("ttp", "mitre", "technique", "attack")):
                if isinstance(v, str):
                    found += TECH_RE.findall(v.upper())
                else:
                    found += _techniques_any(v)
            elif isinstance(v, (dict, list)):
                found += _techniques(v, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            found += _techniques(v, depth + 1)
    return list(dict.fromkeys(found))


def _techniques_any(v: Any, depth: int = 0) -> list[str]:
    if depth > 5:
        return []
    if isinstance(v, str):
        return TECH_RE.findall(v.upper())
    if isinstance(v, dict):
        return [t for x in list(v.keys()) + list(v.values()) for t in _techniques_any(x, depth + 1)]
    if isinstance(v, list):
        return [t for x in v for t in _techniques_any(x, depth + 1)]
    return []


def _tools(obj: dict[str, Any]) -> list[str]:
    raw = _first(obj, "tools", "tooling", "software")
    names: list[str] = []
    if isinstance(raw, dict):
        for v in raw.values():
            names += v if isinstance(v, list) else [v]
    elif isinstance(raw, list):
        names = raw
    out = []
    for n in names:
        n = _first(n, "name", "tool") if isinstance(n, dict) else n
        t = _txt(n, 80)
        if t and not TECH_RE.fullmatch(t):
            out.append(t)
    return list(dict.fromkeys(out))[:60]


def parse_group(g: dict[str, Any]) -> dict[str, Any] | None:
    name = _txt(_first(g, "name", "group", "group_name", "slug"), 64)
    if not name:
        return None
    desc = _first(g, "description", "desc", "profile", "about")
    victims = _first(g, "victims", "victim_count", "count", "posts", "nb_victims")
    return {"name": name.lower(), "display_name": name, "description": _txt(desc if isinstance(desc, str) else None, 1200),
            "victims": victims if isinstance(victims, int) else (len(victims) if isinstance(victims, list) else None),
            "first_seen": _date(_first(g, "firstseen", "first_seen", "first_discovered")),
            "last_seen": _date(_first(g, "lastseen", "last_seen", "last_discovered", "last_victim")),
            "techniques": _techniques(g), "tools": _tools(g),
            "link": f"https://www.ransomware.live/group/{quote(name.lower())}"}


def parse_victim(v: dict[str, Any]) -> dict[str, Any] | None:
    name = _txt(_first(v, "victim", "post_title", "name", "company", "title"), 200)
    if not name:
        return None
    country = str(_first(v, "country", "country_code", "victim_country") or "").strip().upper()[:2]
    url = _first(v, "url", "permalink", "link")
    dom = _txt(_first(v, "domain", "website"), 200)
    return {"id": _txt(_first(v, "id", "victim_id", "_id"), 80), "victim": name,
            "group": (_txt(_first(v, "group", "group_name", "gang"), 64) or "?").lower(),
            "country": country if COUNTRY_RE.fullmatch(country) else None,
            "sector": _txt(_first(v, "activity", "sector", "industry"), 80),
            "attackdate": _date(_first(v, "attackdate", "attack_date", "date")),
            "discovered": _date(_first(v, "discovered", "published", "discovery_date", "added")),
            "domain": dom if dom and ".onion" not in dom.lower() else None,
            "description": _txt(_first(v, "description", "summary"), 400),
            "link": url if isinstance(url, str) and url.startswith("https://www.ransomware.live/") else None,
            "status": "alegação de criminosos — não verificada", "verified": False}


IOC_TYPES = {"ip": "ipv4", "ipv4": "ipv4", "ip-dst": "ipv4", "ip-src": "ipv4", "ipv6": "ipv6", "domain": "domain",
             "hostname": "domain", "fqdn": "domain", "url": "url", "uri": "url", "md5": "md5", "sha1": "sha1",
             "sha-1": "sha1", "sha256": "sha256", "sha-256": "sha256", "hash": None, "email": "email"}


def parse_iocs(data: Any) -> list[dict[str, str]]:
    """Lista de IOCs normalizados; aceita lista de objetos, dicionário tipo→valores ou envelope."""
    pairs: list[tuple[str | None, Any]] = []
    container = data.get("iocs", data) if isinstance(data, dict) else data
    if isinstance(container, dict) and not _rows(container, "iocs"):
        for k, vals in container.items():
            for v in vals if isinstance(vals, list) else [vals]:
                pairs.append((str(k).lower(), v))
    else:
        for r in _rows(container, "iocs") if not isinstance(container, list) else container:
            if isinstance(r, dict):
                pairs.append((str(_first(r, "type", "ioc_type", "kind") or "").lower() or None,
                               _first(r, "value", "ioc", "indicator")))
            elif isinstance(r, str):
                pairs.append((None, r))
    out, seen = [], set()
    for t, v in pairs:
        if not isinstance(v, str) or ".onion" in v.lower():
            continue
        try:
            ioc = normalize(v)
        except ValueError:
            continue
        if ioc.type == "cve":
            continue
        want = IOC_TYPES.get(t or "", None)
        if want and want != ioc.type and not (want == "ipv4" and ioc.type == "ipv6"):
            continue
        if (ioc.type, ioc.value) not in seen:
            seen.add((ioc.type, ioc.value))
            out.append({"type": ioc.type, "value": ioc.value})
    return out[:5000]


# ----------------------------------------------------------------------------- operações
def test_connection(session=None, key: str | None = None) -> dict[str, Any]:
    key = key or _key()
    if not key:
        raise NotConfigured("Cadastre RANSOMWARE_LIVE_API_KEY no cofre (chave gratuita em ransomware.live/my) e desbloqueie o cofre.")
    if not settings().external_lookups:
        raise PermissionError("Consultas externas desativadas (CTI_EXTERNAL_LOOKUPS=false).")
    started = time.time()
    data = _get("pro", "/validate", session=session, key=key, ttl=0)
    ok = not (isinstance(data, dict) and (data.get("valid") is False or str(data.get("status", "")).lower() in {"invalid", "error"}))
    if not ok:
        raise AuthRejected("A API PRO informou que a chave não é válida.")
    return {"ok": True, "mode": "pro", "latency_ms": int((time.time() - started) * 1000),
            "message": "Chave PRO aceita pelo ransomware.live (/validate).", "rate": status()["rate"]}


def groups(session=None) -> dict[str, Any]:
    mode, key = _mode_or_raise()
    data = _get(mode, "/groups", session=session, key=key, ttl=3600 if mode == "pro" else 3600)
    items = [g for g in (parse_group(x) for x in _rows(data, "groups")) if g]
    items.sort(key=lambda g: (g["last_seen"] or ""), reverse=True)
    return _envelope(mode, count=len(items), groups=items)


def group(name: str, session=None) -> dict[str, Any]:
    g = _group_name(name)
    mode, key = _mode_or_raise()
    if mode == "pro":
        try:
            data = _get("pro", f"/groups/{quote(g)}", session=session, key=key, ttl=600)
        except LookupError:
            data = _get("pro", f"/group/{quote(g)}", session=session, key=key, ttl=600)
    else:
        data = _get("v2", f"/group/{quote(g)}", session=session, endpoint="/group", ttl=600)
    raw = data[0] if isinstance(data, list) and data and isinstance(data[0], dict) else (
        data.get("group") if isinstance(data, dict) and isinstance(data.get("group"), dict) else data)
    parsed = parse_group(raw if isinstance(raw, dict) else {}) or {"name": g, "display_name": g, "techniques": [], "tools": []}
    return _envelope(mode, group=parsed)


def _filter(rows: list[dict[str, Any]], countries: list[str] | None, sector: str | None, group_name: str | None = None) -> list[dict]:
    out = []
    for v in rows:
        if countries and v.get("country") not in countries:
            continue
        if sector and sector.lower() not in str(v.get("sector") or "").lower():
            continue
        if group_name and v.get("group") != group_name:
            continue
        out.append(v)
    return out


def victims_recent(countries: list[str] | None = None, sector: str | None = None, session=None,
                   all_countries: bool = False) -> dict[str, Any]:
    mode, key = _mode_or_raise()
    countries = [c.strip().upper() for c in (countries or _countries()) if COUNTRY_RE.fullmatch(c.strip().upper())] or _countries()
    sector = (sector or "").strip()[:60] or None
    data = _get(mode, "/victims/recent" if mode == "pro" else "/recentvictims", session=session, key=key,
                endpoint="/recentvictims", ttl=300)
    rows = [v for v in (parse_victim(x) for x in _rows(data, "victims")) if v]
    items = _filter(rows, None if all_countries else countries, sector)
    items.sort(key=lambda v: v.get("discovered") or v.get("attackdate") or "", reverse=True)
    by_country = {c: sum(v["country"] == c for v in items) for c in countries}
    return _envelope(mode, countries=countries, sector=sector, total_received=len(rows), count=len(items),
                     by_country=by_country, victims=items, claim_note=CLAIM_NOTE,
                     filter_note="Filtro por país/setor aplicado localmente sobre as vítimas recentes.")


def victims_search(q: str, session=None) -> dict[str, Any]:
    term = re.sub(r"\s+", " ", str(q or "")).strip()
    if not (3 <= len(term) <= 100) or any(ord(c) < 32 for c in term):
        raise ValueError("Informe um termo de 3 a 100 caracteres.")
    mode, key = _mode_or_raise()
    if mode == "pro":
        data = _get("pro", "/victims/search", params={"q": term}, session=session, key=key, ttl=300)
    else:
        data = _get("v2", f"/searchvictims/{quote(term)}", session=session, endpoint="/searchvictims", ttl=300)
    items = [v for v in (parse_victim(x) for x in _rows(data, "victims")) if v]
    return _envelope(mode, query=term, count=len(items), victims=items, claim_note=CLAIM_NOTE)


def iocs(group_name: str, session=None) -> dict[str, Any]:
    g = _group_name(group_name)
    mode, key = _mode_or_raise(require_pro=True)
    data = _get("pro", f"/iocs/{quote(g)}", session=session, key=key, ttl=1800)
    items = parse_iocs(data)
    by_type: dict[str, int] = {}
    for i in items:
        by_type[i["type"]] = by_type.get(i["type"], 0) + 1
    return _envelope(mode, group=g, count=len(items), by_type=by_type, iocs=items)


YARA_LICENSE_NOTE = ("Regra de terceiros publicada pelo ransomware.live (API PRO), reproduzida sem modificação com atribuição; "
                     "verifique os termos de uso/licença da fonte antes de redistribuir.")


def parse_yara(data: Any, group: str) -> list[dict[str, Any]]:
    """Regras YARA do /yara/{grupo} (formato tolerante: texto, lista de textos ou de objetos)."""
    out: list[dict[str, Any]] = []
    rows: list[Any]
    if isinstance(data, str):
        rows = [data]
    elif isinstance(data, dict):
        inner = data.get("yara") or data.get("rules") or data.get("data") or data.get("results")
        rows = inner if isinstance(inner, list) else [inner] if inner else [data]
    elif isinstance(data, list):
        rows = data
    else:
        rows = []
    for r in rows[:50]:
        if isinstance(r, str):
            text, name, author, url = r, None, None, None
        elif isinstance(r, dict):
            text = _first(r, "content", "rule", "yara", "text", "source", "body")
            name, author, url = _first(r, "name", "rule_name", "filename", "title"), _first(r, "author"), _first(r, "url", "link", "source_url")
        else:
            continue
        if not isinstance(text, str) or "rule" not in text or "condition" not in text:
            continue
        m = re.search(r"rule\s+([A-Za-z_][A-Za-z0-9_]*)", text)
        out.append({"name": _txt(name, 160) or (m.group(1) if m else f"{group}_yara"), "author": _txt(author, 120),
                    "url": url if isinstance(url, str) and url.startswith("https://") else None,
                    "source": f"ransomware.live PRO /yara/{group}", "license_note": YARA_LICENSE_NOTE, "text": text[:200_000]})
    return out


def yara(group_name: str, session=None) -> dict[str, Any]:
    """Regras YARA de referência do grupo (somente API PRO)."""
    g = _group_name(group_name)
    mode, key = _mode_or_raise(require_pro=True)
    data = _get("pro", f"/yara/{quote(g)}", session=session, key=key, ttl=3600)
    rules = parse_yara(data, g)
    return _envelope(mode, group=g, count=len(rules), rules=rules,
                     note=None if rules else "O ransomware.live não publicou regras YARA para este grupo.")


def import_group(group_name: str, include_iocs: bool = True, include_victims: bool = True, session=None) -> dict[str, Any]:
    """Grupo → intrusion-set; técnicas/ferramentas declaradas → 'uses'; IOCs → 'indicates';
    vítimas → identity com 'targets' marcado como NÃO VERIFICADO (alegação de criminosos)."""
    from .knowledge import stix
    from .knowledge.store import kb
    g = _group_name(group_name)
    detail = group(g, session=session)
    info, mode = detail["group"], detail["mode"]
    ioc_items, ioc_error = [], None
    if include_iocs:
        try:
            ioc_items = iocs(g, session=session)["iocs"]
        except (NotAvailable, LookupError, RateLimited, RansomwareLiveError) as exc:
            ioc_error = str(exc)
    victims, victim_error = [], None
    if include_victims:
        try:
            victims = [v for v in victims_recent(session=session, all_countries=True)["victims"]
                       if v["group"] == g]
        except (LookupError, RateLimited, RansomwareLiveError) as exc:
            victim_error = str(exc)
    today = datetime.now(timezone.utc).strftime("%d/%m/%Y")
    counts = {"techniques": 0, "tools": 0, "iocs": 0, "victims": 0}
    with kb() as s:
        ident = s.source_identity("ransomware.live")
        rep = s.report(("ransomware.live", g, datetime.now(timezone.utc).date().isoformat()),
                       f"ransomware.live — perfil do grupo {info['display_name']} ({today})", "ransomware.live", None,
                       confidence=60, description=(info.get("description") or "")[:1500],
                       external_references=[{"source_name": "ransomware.live", "url": info["link"]}], origin="ransomware.live",
                       labels=["threat-actor"])
        isid = s.named("intrusion-set", info["display_name"], "ransomware.live", ident, 60, lookup_types=("intrusion-set",),
                       extra={"description": info.get("description") or f"Grupo de ransomware monitorado pelo ransomware.live ({mode}).",
                              "first_seen": stix.ts(info.get("first_seen")), "last_seen": stix.ts(info.get("last_seen")),
                              "x_cti_tags": ["ransomware"],
                              "external_references": [{"source_name": "ransomware.live", "url": info["link"]}]})
        s.link(rep, isid, 60, "grupo listado no ransomware.live")
        for tid in info.get("techniques") or []:
            ap = s.find_alias(f"extid:{tid.lower()}") or s.upsert_object(
                {"type": "attack-pattern", "id": stix.stable_id("attack-pattern", tid), "name": tid, "created_by_ref": ident,
                 "external_references": [{"source_name": "mitre-attack", "external_id": tid}]}, origin="ransomware.live", confidence=60)
            s.relate(isid, "uses", ap, rep, 60, f"ransomware.live: técnica {tid} declarada no perfil do grupo", "ransomware.live", ident)
            counts["techniques"] += 1
        for tool in info.get("tools") or []:
            tid = s.named("tool", tool, "ransomware.live", ident, 60, lookup_types=("tool", "malware"))
            s.link(rep, tid, 60, f"ferramenta {tool} declarada no perfil")
            s.relate(isid, "uses", tid, rep, 60, f"ransomware.live: ferramenta {tool} declarada no perfil do grupo", "ransomware.live", ident)
            counts["tools"] += 1
        for i in ioc_items:
            try:
                obs = s.observable(i["type"], i["value"], origin="ransomware.live")
            except ValueError:
                continue
            s.link(rep, obs, 60, "IOC publicado pelo ransomware.live para o grupo")
            s.relate(obs, "indicates", isid, rep, 60, f"ransomware.live /iocs/{g}", "ransomware.live", ident)
            counts["iocs"] += 1
        for v in victims[:500]:
            vid = s.upsert_object({"type": "identity", "id": stix.stable_id("identity", "vitima", v["victim"]), "name": v["victim"],
                                   "identity_class": "organization", "sectors": [v["sector"]] if v.get("sector") else [],
                                   "x_cti_country": v.get("country"), "x_cti_claim": CLAIM_NOTE, "created_by_ref": ident},
                                  origin="ransomware.live", confidence=15)
            s.link(rep, vid, 15, "vítima alegada (site de vazamento)")
            s.relate(isid, "targets", vid, rep, 15, f"Alegação de criminosos: {v['victim']} listada pelo grupo {g} "
                                                    f"(ataque estimado {v.get('attackdate') or '—'}; descoberto {v.get('discovered') or '—'})",
                     "ransomware.live", ident, unverified=True, first_seen=v.get("attackdate") or v.get("discovered"))
            counts["victims"] += 1
    return {"group": g, "mode": mode, "intrusion_set_id": isid, "report_id": rep, "imported": counts,
            "iocs_error": ioc_error, "victims_error": victim_error, "warning": V2_WARNING if mode == "v2" else None,
            "claim_note": CLAIM_NOTE, "mapping_note": MAPPING_NOTE}
