"""Ameaças fora da superfície: vazamentos, ransomware, Telegram, paste sites e vulnerabilidades.

Para cada nome monitorado, procura sinais em fontes públicas e legais:

* **Sites de vazamento de ransomware** (via ransomware.live, que acompanha os sites de extorsão
  dos grupos): o nome ou o domínio aparece como vítima reivindicada? Os endereços .onion nunca
  são acessados nem guardados.
* **Canais públicos do Telegram** escolhidos no dashboard (pré-visualização pública t.me/s/):
  mensagens que citam o nome.
* **Paste sites e código público**: Pastebin (API de scraping, exige conta PRO com IP liberado)
  e GitHub (busca de código, exige token): o nome ou domínio aparece em textos públicos,
  com destaque para o que parece credencial.
* **Vazamentos conhecidos** (catálogo público do Have I Been Pwned).
* **Vulnerabilidades das tecnologias usadas pela empresa**: CVEs recentes no NVD, presença no
  CISA KEV (exploradas ativamente) e probabilidade de exploração (EPSS / FIRST).

Fóruns fechados não são acessados: exigiriam contas, Tor e interação com criminosos. Esse papel
fica com os sites de vazamento, os canais do Telegram e, se desejado, feeds comerciais.
Somente o termo pesquisado sai da máquina; nada é publicado, baixado ou enviado.
"""
from __future__ import annotations

import hashlib
import html
import json
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import quote, quote_plus

import requests

from . import news, social
from .config import settings
from .db import connection, utcnow

SOURCES = {
    "ransomware": ("Sites de vazamento de ransomware (ransomware.live PRO; v2 gratuita só como alternativa)", None),
    "telegram": ("Canais públicos do Telegram", None),
    "pastebin": ("Pastebin (API de scraping PRO)", None),
    "github": ("Código público no GitHub", "GITHUB_TOKEN"),
    "breaches": ("Vazamentos conhecidos (Have I Been Pwned)", None),
}
CRED_PATTERNS = re.compile(r"(passw(or)?d|senha|pwd|api[_-]?key|secret|token|BEGIN (RSA |OPENSSH )?PRIVATE KEY|"
                           r"aws_access_key_id|smtp|ftp://|@[a-z0-9.-]+\.[a-z]{2,}:\S{4,})", re.I)
CHANNEL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{4,31}$")
SEV_ORDER = {"alto": 0, "médio": 1, "baixo": 2, "informativo": 3}


# ============================================================================ utilitários
def _key(name: str | None) -> str:
    return social._key(name)


def _text(session, url: str, timeout: int, headers: dict | None = None) -> str:
    resp = session.get(url, timeout=timeout, headers={"User-Agent": news.USER_AGENT, **(headers or {})}, stream=True)
    resp.raise_for_status()
    size, chunks = 0, []
    for chunk in resp.iter_content(65536):
        size += len(chunk)
        if size > news.MAX_BYTES:
            raise ValueError("Resposta excede 5 MB")
        chunks.append(chunk)
    return b"".join(chunks).decode("utf-8", "replace")


def _item(source: str, title: str, link: str | None, date: Any, text: str = "", extra: dict | None = None) -> dict:
    ident = f"{source}|{link or title}"
    return {"id": hashlib.sha256(ident.encode()).hexdigest()[:24], "source": source, "title": news._clean(title, 300),
            "link": news._safe_link(link), "date": social._ts(date), "text": news._clean(text, 800), **(extra or {})}


def _domains(term: str) -> list[str]:
    """Domínios oficiais cadastrados para o nome (usados para casar vítimas e vazamentos)."""
    out = []
    for o in social.list_official(term):
        v = social._official_key(o["value"])
        if re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", v):
            out.append(v)
    return out


def _mentions(term: str, domains: list[str], *texts: str) -> bool:
    blob = " ".join(t for t in texts if t).lower()
    return news._matches(term, blob) or any(d in blob for d in domains)


def _snippet(term: str, text: str, size: int = 280) -> str:
    plain = news._plain(text)
    pos = plain.find(news._plain(term))
    if pos < 0:
        return text[:size]
    start = max(0, pos - size // 2)
    return ("…" if start else "") + text[start:start + size] + ("…" if start + size < len(text) else "")


# ============================================================================ coletores
def _ransomware(session, term, days, timeout, domains):
    """Vítimas reivindicadas citando o nome: API PRO do ransomware.live com chave; v2 gratuita só como alternativa."""
    from . import ransomware_live as rl
    mode, _ = rl._mode_or_raise()
    if mode == "pro":
        data = rl._get("pro", "/victims/search", params={"q": term}, session=session, key=rl._key(), ttl=300)
    else:
        data = rl._get("v2", f"/searchvictims/{quote(term)}", session=session, endpoint="/searchvictims", ttl=0)
    rows = rl._rows(data, "victims")
    out = []
    for v in rows or []:
        name, dom = str(v.get("victim") or v.get("post_title") or ""), str(v.get("domain") or v.get("website") or "")
        if not _mentions(term, domains, name, dom):
            continue
        page = v.get("url") if str(v.get("url", "")).startswith("https://www.ransomware.live/") else None
        out.append(_item("ransomware", f"{name} — reivindicado pelo grupo {v.get('group') or v.get('group_name') or '?'}",
                         page, v.get("attackdate") or v.get("discovered") or v.get("published"),
                         str(v.get("description") or ""),
                         {"group": news._clean(v.get("group") or v.get("group_name"), 60), "victim": news._clean(name, 200),
                          "domain": news._clean(dom, 200), "country": news._clean(v.get("country"), 10),
                          "sector": news._clean(v.get("activity"), 80), "api": "PRO" if mode == "pro" else "v2 (uso pessoal)"}))
    return out


class _TgParser:
    POST = re.compile(r'data-post="([A-Za-z0-9_]+/\d+)"')
    TEXT = re.compile(r'<div class="tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>', re.S)
    TIME = re.compile(r'<time[^>]*datetime="([^"]+)"')

    @classmethod
    def parse(cls, raw: str) -> list[dict]:
        msgs = []
        parts = raw.split('class="tgme_widget_message ')
        for part in parts[1:]:
            post, text, when = cls.POST.search(part), cls.TEXT.search(part), cls.TIME.search(part)
            if not post or not text:
                continue
            body = html.unescape(re.sub(r"<br\s*/?>", "\n", text.group(1)))
            body = re.sub(r"<[^>]+>", " ", body)
            msgs.append({"post": post.group(1), "text": re.sub(r"[ \t]+", " ", body).strip(),
                         "date": when.group(1) if when else None})
        return msgs


def _telegram(session, term, days, timeout, domains):
    out = []
    for ch in list_channels():
        name = ch["name"]
        raw = _text(session, f"https://t.me/s/{name}", timeout)
        for m in _TgParser.parse(raw):
            if not _mentions(term, domains, m["text"]):
                continue
            out.append(_item("telegram", f"Telegram @{name}", f"https://t.me/{m['post']}", m["date"],
                             _snippet(term, m["text"]), {"channel": name}))
    return out


def _pastebin(session, term, days, timeout, domains):
    if os.getenv("CTI_PASTEBIN_SCRAPING", "false").strip().lower() not in {"1", "true", "yes", "on"}:
        raise LookupError("ative CTI_PASTEBIN_SCRAPING=true (exige conta PRO do Pastebin com o IP liberado)")
    listing = social._json(session, "https://scrape.pastebin.com/api_scraping.php?limit=100", timeout)
    out = []
    for p in listing or []:
        key = str(p.get("key", ""))
        if not re.fullmatch(r"[A-Za-z0-9]{4,16}", key):
            continue
        body = _text(session, f"https://scrape.pastebin.com/api_scrape_item.php?i={key}", timeout)
        if not _mentions(term, domains, p.get("title", ""), body):
            continue
        out.append(_item("pastebin", p.get("title") or f"Paste {key}", f"https://pastebin.com/{key}", p.get("date"),
                         _snippet(term, body), {"credentials": bool(CRED_PATTERNS.search(body))}))
    return out


def _github(session, term, days, timeout, domains):
    token = _key("GITHUB_TOKEN")
    if not token:
        raise LookupError("sem chave")
    out = []
    for q in [f'"{term}"'] + [f'"{d}"' for d in domains[:3]]:
        data = social._json(session, f"https://api.github.com/search/code?per_page=30&q={quote_plus(q)}", timeout,
                            {"Accept": "application/vnd.github.text-match+json", "Authorization": f"Bearer {token}"})
        for it in (data or {}).get("items", []):
            frag = " ".join(m.get("fragment", "") for m in it.get("text_matches", []) or [])
            repo = (it.get("repository") or {}).get("full_name", "")
            out.append(_item("github", f"{repo} · {it.get('path', '')}", it.get("html_url"), None, frag,
                             {"credentials": bool(CRED_PATTERNS.search(frag)), "repo": news._clean(repo, 120)}))
    return out


def _breaches(session, term, days, timeout, domains):
    out = []
    targets = [None] + domains[:5]
    seen = set()
    for dom in targets:
        url = "https://haveibeenpwned.com/api/v3/breaches" + (f"?domain={quote(dom)}" if dom else "")
        for b in social._json(session, url, timeout) or []:
            name = str(b.get("Name", ""))
            if name in seen:
                continue
            if not (dom or _mentions(term, [], b.get("Title", ""), b.get("Domain", ""), name)):
                continue
            seen.add(name)
            out.append(_item("breaches", f"Vazamento {b.get('Title') or name}", f"https://haveibeenpwned.com/PwnedWebsites#{name}",
                             b.get("BreachDate"), ", ".join((b.get("DataClasses") or [])[:8]),
                             {"pwn_count": b.get("PwnCount"), "domain": news._clean(b.get("Domain"), 120),
                              "official_domain": bool(dom) or b.get("Domain", "").lower() in domains,
                              "added": social._ts(b.get("AddedDate"))}))
    return out


FETCHERS: dict[str, Callable] = {"ransomware": _ransomware, "telegram": _telegram, "pastebin": _pastebin,
                                 "github": _github, "breaches": _breaches}


# ============================================================================ análise
def score(item: dict, days: int) -> dict:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    recent = bool(item.get("date") and item["date"] >= cutoff)
    reasons, sev = [], "baixo"
    src = item["source"]
    if src == "ransomware":
        sev = "alto"
        reasons.append("nome ou domínio listado como vítima em site de extorsão (alegação de criminosos, não confirmada)")
    elif src == "telegram":
        risk = news.classify(item.get("text", ""))
        sev = {"alto": "alto", "médio": "médio"}.get(risk["severity"], "baixo")
        if risk["categories"]:
            reasons.append("categorias: " + ", ".join(risk["categories"]))
        item["keywords"] = risk["keywords"]
    elif src in {"pastebin", "github"}:
        sev = "alto" if item.get("credentials") else "médio"
        reasons.append("possível credencial ou segredo exposto" if item.get("credentials") else "nome citado em texto público")
    elif src == "breaches":
        sev = "alto" if item.get("official_domain") else "médio"
        reasons.append("vazamento envolvendo domínio oficial" if item.get("official_domain") else "vazamento citando o nome")
        recent = bool(item.get("added") and item["added"] >= cutoff)
    if recent:
        reasons.append("recente")
    elif sev == "alto" and src in {"breaches"}:
        sev = "médio"
    return dict(item, severity=sev, recent=recent, reasons=reasons)


def collect(term: str, days: int = 30, sources: list[str] | None = None,
            session: requests.Session | None = None, save: bool = True) -> dict[str, Any]:
    cfg = settings()
    if not cfg.external_lookups:
        raise PermissionError("Consultas externas desativadas. Defina CTI_EXTERNAL_LOOKUPS=true no .env e reinicie.")
    term = news.validate_term(term)
    days = max(1, min(365, int(days)))
    chosen = [s for s in (sources or list(FETCHERS)) if s in FETCHERS]
    if not chosen:
        raise ValueError("Nenhuma fonte válida selecionada.")
    session = session or requests.Session()
    domains = _domains(term)
    known = _known(term)
    status, merged = {}, {}
    for name in chosen:
        try:
            if name == "telegram" and not list_channels():
                raise LookupError("cadastre canais na aba Canais do Telegram")
            raw = FETCHERS[name](session, term, days, cfg.request_timeout, domains)
            status[name] = {"status": "ok", "count": len(raw)}
            if name == "ransomware":
                from . import ransomware_live as rl
                if rl.current_mode()[0] == "v2":
                    status[name]["warning"] = rl.V2_WARNING
        except _rate_limited() as exc:
            status[name] = {"status": "rate_limited", "count": 0, "error": str(exc), "retry_after": exc.retry_after}
            continue
        except LookupError as exc:
            msg = str(exc)
            status[name] = {"status": "not_configured", "count": 0,
                            "error": f"cadastre {SOURCES[name][1]} no cofre" if msg == "sem chave" else msg}
            continue
        except (requests.RequestException, ValueError, RuntimeError) as exc:
            code = getattr(getattr(exc, "response", None), "status_code", None)
            status[name] = {"status": "error", "count": 0, "error": f"HTTP {code}" if code else type(exc).__name__}
            continue
        for it in raw:
            if it["id"] not in merged:
                s = score(it, days)
                s["new"] = bool(known) and it["id"] not in known
                s["term"] = term
                merged[it["id"]] = s
    items = sorted(merged.values(), key=lambda i: i.get("date") or "", reverse=True)
    items.sort(key=lambda i: (SEV_ORDER[i["severity"]], not i.get("new")))
    if save:
        _save(term, items)
        from . import notify  # v2.4.0: 🆕 risco alto → notify (só se o administrador ligou o evento)
        notify.emit_safe("brand_high", notify.brand_items(items, "vazamentos"), term)
    return {"term": term, "days": days, "collected_at": utcnow(), "baseline": not known, "sources": status,
            "official_domains": domains,
            "summary": {"total": len(items), "alto": sum(i["severity"] == "alto" for i in items),
                        "médio": sum(i["severity"] == "médio" for i in items), "new": sum(bool(i.get("new")) for i in items),
                        **{k: sum(i["source"] == k for i in items) for k in FETCHERS}},
            "items": items}


def _rate_limited():
    from .ransomware_live import RateLimited
    return RateLimited


def configured_sources() -> dict[str, Any]:
    out = {}
    for name, (label, secret) in SOURCES.items():
        ok = True if not secret else bool(_key(secret))
        if name == "pastebin":
            ok = os.getenv("CTI_PASTEBIN_SCRAPING", "false").strip().lower() in {"1", "true", "yes", "on"}
        if name == "telegram":
            ok = bool(list_channels())
        out[name] = {"label": label, "key": secret, "configured": ok}
    return out


# ============================================================================ vulnerabilidades das tecnologias
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _cvss(metrics: dict) -> tuple[float | None, str]:
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in (metrics or {}).get(k, []) or []:
            d = m.get("cvssData") or {}
            if d.get("baseScore") is not None:
                return float(d["baseScore"]), str(d.get("baseSeverity") or m.get("baseSeverity") or "")
    return None, ""


def vulns(days: int = 30, session: requests.Session | None = None) -> dict[str, Any]:
    """CVEs recentes das tecnologias monitoradas + KEV (exploradas) + EPSS (probabilidade de exploração)."""
    cfg = settings()
    if not cfg.external_lookups:
        raise PermissionError("Consultas externas desativadas. Defina CTI_EXTERNAL_LOOKUPS=true no .env e reinicie.")
    techs = [t["name"] for t in list_tech()]
    if not techs:
        raise ValueError("Cadastre as tecnologias usadas pela empresa (ex.: Fortinet FortiGate, SAP, VMware ESXi).")
    days = max(1, min(120, int(days)))
    session = session or requests.Session()
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    fmt = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S.000")
    status, found = {}, {}
    key = _key("NVD_API_KEY")
    for tech in techs:
        url = ("https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=200"
               f"&keywordSearch={quote_plus(tech)}&pubStartDate={fmt(start)}&pubEndDate={fmt(end)}")
        try:
            data = social._json(session, url, max(cfg.request_timeout, 30), {"apiKey": key} if key else None)
            status[tech] = {"status": "ok", "count": len(data.get("vulnerabilities", []))}
        except (requests.RequestException, ValueError) as exc:
            code = getattr(getattr(exc, "response", None), "status_code", None)
            status[tech] = {"status": "error", "count": 0, "error": f"HTTP {code}" if code else type(exc).__name__}
            continue
        for v in data.get("vulnerabilities", []):
            c = v.get("cve", {})
            cid = c.get("id")
            if not cid:
                continue
            desc = next((d.get("value") for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
            base, sevtxt = _cvss(c.get("metrics", {}))
            row = found.setdefault(cid, {"cve": cid, "published": social._ts(c.get("published")), "cvss": base,
                                         "cvss_severity": sevtxt, "description": news._clean(desc, 400),
                                         "technologies": [], "link": f"https://nvd.nist.gov/vuln/detail/{cid}"})
            if tech not in row["technologies"]:
                row["technologies"].append(tech)
    kev = {}
    try:
        kev = {k["cveID"]: k for k in social._json(session, KEV_URL, max(cfg.request_timeout, 30)).get("vulnerabilities", [])}
        status["CISA KEV"] = {"status": "ok", "count": len(kev)}
    except (requests.RequestException, ValueError, AttributeError) as exc:
        status["CISA KEV"] = {"status": "error", "count": 0, "error": type(exc).__name__}
    # CVEs do KEV que citam as tecnologias, mesmo publicadas antes da janela
    for cid, k in kev.items():
        blob = f"{k.get('vendorProject', '')} {k.get('product', '')}".lower()
        hit = [t for t in techs if all(w in blob for w in news._plain(t).split())]
        if hit and cid not in found and k.get("dateAdded", "") >= start.strftime("%Y-%m-%d"):
            found[cid] = {"cve": cid, "published": social._ts(k.get("dateAdded")), "cvss": None, "cvss_severity": "",
                          "description": news._clean(k.get("shortDescription"), 400), "technologies": hit,
                          "link": f"https://nvd.nist.gov/vuln/detail/{cid}"}
    epss = {}
    ids = list(found)
    for i in range(0, len(ids), 80):
        try:
            data = social._json(session, "https://api.first.org/data/v1/epss?cve=" + ",".join(ids[i:i + 80]), cfg.request_timeout)
            epss.update({d["cve"]: float(d.get("epss", 0)) for d in data.get("data", [])})
        except (requests.RequestException, ValueError, KeyError, TypeError):
            status["EPSS"] = {"status": "error", "count": 0}
    if ids and "EPSS" not in status:
        status["EPSS"] = {"status": "ok", "count": len(epss)}
    rows = []
    for cid, r in found.items():
        k = kev.get(cid)
        r.update(kev=bool(k), kev_added=k.get("dateAdded") if k else None,
                 ransomware=(k or {}).get("knownRansomwareCampaignUse") == "Known", epss=epss.get(cid))
        reasons = []
        if r["kev"]:
            reasons.append("explorada ativamente (CISA KEV)")
        if r["ransomware"]:
            reasons.append("usada em campanhas de ransomware")
        if (r["epss"] or 0) >= 0.1:
            reasons.append(f"EPSS {r['epss']:.0%}")
        if (r["cvss"] or 0) >= 9:
            reasons.append(f"CVSS {r['cvss']}")
        if r["kev"] or (r["epss"] or 0) >= 0.5:
            sev = "alto"
        elif (r["cvss"] or 0) >= 7 or (r["epss"] or 0) >= 0.1:
            sev = "médio"
        else:
            sev = "baixo"
        rows.append(dict(r, severity=sev, reasons=reasons))
    rows.sort(key=lambda r: (SEV_ORDER[r["severity"]], -(r["epss"] or 0), -(r["cvss"] or 0)))
    return {"days": days, "collected_at": utcnow(), "technologies": techs, "sources": status,
            "summary": {"total": len(rows), "kev": sum(r["kev"] for r in rows), "alto": sum(r["severity"] == "alto" for r in rows),
                        "ransomware": sum(r["ransomware"] for r in rows)},
            "cves": rows}


# ============================================================================ persistência
SCHEMA = """
CREATE TABLE IF NOT EXISTS ug_items (
 id TEXT NOT NULL, term TEXT NOT NULL, source TEXT NOT NULL, first_seen TEXT NOT NULL, severity TEXT NOT NULL,
 data_json TEXT NOT NULL, PRIMARY KEY (id, term)
);
CREATE TABLE IF NOT EXISTS tg_channels (name TEXT PRIMARY KEY, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tech_watch (name TEXT PRIMARY KEY, created_at TEXT NOT NULL);
"""


def _run(fn):
    ctx = connection()
    conn = ctx.__enter__()
    try:
        conn.executescript(SCHEMA)
        return fn(conn)
    finally:
        ctx.__exit__(None, None, None)


def _known(term: str) -> set[str]:
    return _run(lambda c: {r[0] for r in c.execute("SELECT id FROM ug_items WHERE term=?", (term,))})


def _save(term: str, items: list[dict]) -> None:
    def go(c):
        for i in items:
            c.execute("INSERT OR IGNORE INTO ug_items(id,term,source,first_seen,severity,data_json) VALUES (?,?,?,?,?,?)",
                      (i["id"], term, i["source"], utcnow(), i["severity"],
                       json.dumps({k: v for k, v in i.items() if k != "new"}, ensure_ascii=False)))
    _run(go)


def history(term: str | None = None, source: str | None = None, limit: int = 1000) -> list[dict]:
    sql, args = "SELECT first_seen, data_json FROM ug_items WHERE 1=1", []
    if term:
        sql += " AND term=?"; args.append(term)
    if source in FETCHERS:
        sql += " AND source=?"; args.append(source)
    sql += " ORDER BY first_seen DESC LIMIT ?"; args.append(max(1, min(5000, int(limit))))
    return _run(lambda c: [dict(json.loads(r["data_json"]), first_seen=r["first_seen"]) for r in c.execute(sql, args)])


_TABLES = {"tg_channels", "tech_watch"}


def _list(table: str) -> list[dict]:
    if table not in _TABLES:  # nomes de tabela nunca vêm do usuário
        raise ValueError("Lista inválida")
    return _run(lambda c: [dict(r) for r in c.execute(f"SELECT name, created_at FROM {table} ORDER BY name")])


def list_channels() -> list[dict]:
    return _list("tg_channels")


def list_tech() -> list[dict]:
    return _list("tech_watch")


def add_channel(name: str) -> dict:
    name = (name or "").strip()
    name = re.sub(r"^(https?://)?(t\.me|telegram\.me)/(s/)?", "", name).lstrip("@").strip("/")
    if not CHANNEL_RE.fullmatch(name):
        raise ValueError("Informe o @ do canal público (5 a 32 letras, números ou _), ex.: @canal_exemplo.")
    def go(c):
        if c.execute("SELECT COUNT(*) FROM tg_channels").fetchone()[0] >= 100:
            raise ValueError("Limite de 100 canais.")
        c.execute("INSERT OR IGNORE INTO tg_channels(name,created_at) VALUES (?,?)", (name, utcnow()))
    _run(go)
    return {"name": name}


def add_tech(name: str) -> dict:
    name = re.sub(r"\s+", " ", (name or "")).strip()
    if not (2 <= len(name) <= 80) or any(ord(ch) < 32 for ch in name):
        raise ValueError("Informe a tecnologia (2 a 80 caracteres), ex.: Fortinet FortiGate.")
    def go(c):
        if c.execute("SELECT COUNT(*) FROM tech_watch").fetchone()[0] >= 50:
            raise ValueError("Limite de 50 tecnologias.")
        c.execute("INSERT OR IGNORE INTO tech_watch(name,created_at) VALUES (?,?)", (name, utcnow()))
    _run(go)
    return {"name": name}


def remove(table: str, name: str) -> dict:
    if table not in _TABLES:
        raise ValueError("Lista inválida")
    return {"removed": bool(_run(lambda c: c.execute(f"DELETE FROM {table} WHERE name=?", (name,)).rowcount))}
