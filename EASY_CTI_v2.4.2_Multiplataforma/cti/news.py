"""Monitoramento de marca em feeds de notícia.

Coleta menções públicas a um nome (empresa, marca, produto ou executivo) em feeds de
notícia abertos, sem chave de API:

* Google Notícias (RSS de busca)
* Bing Notícias (RSS de busca)
* GDELT DOC 2.0 (índice global de notícias, JSON)
* feeds RSS/Atom extras definidos em CTI_NEWS_FEEDS (ex.: sites de segurança), filtrados pelo termo

Cada notícia é normalizada para JSON, deduplicada, classificada por categoria de risco
(vazamento, ransomware, fraude/golpe, phishing, ataque, jurídico/regulatório) e gravada no banco
local para histórico e detecção do que é novo. Somente o termo pesquisado sai da máquina.
"""
from __future__ import annotations

import hashlib
import html
import json
import re
import unicodedata
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable
from urllib.parse import quote_plus, urlparse
from xml.etree import ElementTree as ET

import requests

from .config import settings
from .db import connection, utcnow

MAX_BYTES = 5 * 1024 * 1024
USER_AGENT = "CTI-BrandMonitor/1.4 (+uso interno de seguranca)"
SOURCES = {"google_news": "Google Notícias", "bing_news": "Bing Notícias", "gdelt": "GDELT", "custom": "Feeds extras"}

# Categorias de risco por palavras-chave (pt-BR e inglês). Ordem = prioridade.
CATEGORIES: list[tuple[str, int, tuple[str, ...]]] = [
    ("vazamento", 3, ("vazamento", "vazou", "vazados", "dados expostos", "exposicao de dados", "data leak", "data breach",
                      "breach", "leaked", "exfiltr", "lgpd")),
    ("ransomware", 3, ("ransomware", "sequestro de dados", "lockbit", "akira", "blackcat", "alphv", "clop", "extorsao",
                       "extortion", "criptografaram")),
    ("ataque cibernetico", 3, ("ataque hacker", "ataque cibernetico", "ciberataque", "cyberattack", "cyber attack",
                               "hackers", "hacker", "invasao", "invadido", "incidente de seguranca", "security incident",
                               "ddos", "malware", "dark web", "deep web")),
    ("fraude/golpe", 2, ("golpe", "golpistas", "fraude", "fraudulento", "scam", "fraud", "site falso", "perfil falso",
                         "falsificad", "pirataria", "counterfeit", "boleto falso")),
    ("phishing", 2, ("phishing", "e-mail falso", "email falso", "smishing", "vishing", "engenharia social")),
    ("juridico/regulatorio", 1, ("processo judicial", "processada", "processado", "multa", "anpd", "procon", "ministerio publico", "investigacao",
                                 "lawsuit", "recall", "cvm", "acao judicial", "condenad")),
    ("operacional", 1, ("demiss", "greve", "incendio", "paralisa", "fechamento de fabrica", "layoff", "acidente")),
]


# ============================================================================ utilitários
def _plain(text: str) -> str:
    text = unicodedata.normalize("NFKD", text or "")
    return "".join(c for c in text if not unicodedata.combining(c)).lower()


def _clean(text: Any, size: int = 600) -> str:
    if not isinstance(text, str):
        return ""
    text = re.sub(r"<[^>]+>", " ", html.unescape(text))
    return re.sub(r"\s+", " ", text).strip()[:size]


def _safe_link(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value if urlparse(value).scheme in {"http", "https"} and len(value) <= 2000 else None


def _date(value: Any) -> str | None:
    if not value or not isinstance(value, str):
        return None
    value = value.strip()
    try:
        dt = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        dt = None
    if dt is None:
        for fmt in ("%Y%m%dT%H%M%SZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f%z"):
            try:
                dt = datetime.strptime(value, fmt)
                break
            except ValueError:
                continue
    if dt is None:
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def validate_term(term: str) -> str:
    term = re.sub(r"\s+", " ", (term or "")).strip()
    if len(term) < 3 or len(term) > 120:
        raise ValueError("Informe um termo entre 3 e 120 caracteres.")
    if any(ord(c) < 32 for c in term):
        raise ValueError("Termo contém caracteres inválidos.")
    return term


def _matches(term: str, *texts: str) -> bool:
    needle = _plain(term).strip('"')
    blob = _plain(" ".join(t for t in texts if t))
    return bool(needle) and needle in blob


def classify(text: str) -> dict[str, Any]:
    """Categorias de risco encontradas no título/resumo e uma severidade 0-3."""
    plain = _plain(text)
    found, severity, keywords = [], 0, []
    for name, weight, words in CATEGORIES:
        hits = [w for w in words if re.search(r"(?<![a-z])" + re.escape(w), plain)]
        if hits:
            found.append(name)
            keywords.extend(hits[:3])
            severity = max(severity, weight)
    level = {3: "alto", 2: "médio", 1: "baixo", 0: "informativo"}[severity]
    return {"categories": found, "severity": level, "keywords": keywords[:8]}


def _id(link: str | None, title: str) -> str:
    base = _plain(re.sub(r"\s+-\s+[^-]{2,60}$", "", title))  # remove " - Veículo" do Google Notícias
    base = re.sub(r"[^a-z0-9 ]", "", base).strip() or (link or "")
    return hashlib.sha256(base.encode()).hexdigest()[:24]


def article(term: str, source: str, title: str, link: str | None, published: str | None,
            outlet: str = "", summary: str = "", language: str = "", country: str = "") -> dict[str, Any] | None:
    title = _clean(title, 300)
    if not title:
        return None
    summary = _clean(summary, 600)
    risk = classify(f"{title} {summary}")
    return {"id": _id(link, title), "term": term, "title": title, "link": _safe_link(link),
            "outlet": _clean(outlet, 120), "source": source, "published": _date(published),
            "summary": summary, "language": _clean(language, 20), "country": _clean(country, 40),
            "mentions_term": _matches(term, title, summary), **risk}


# ============================================================================ coleta
def _get(session: requests.Session, url: str, timeout: int) -> bytes:
    resp = session.get(url, timeout=timeout, headers={"User-Agent": USER_AGENT}, stream=True)
    resp.raise_for_status()
    chunks, size = [], 0
    for chunk in resp.iter_content(65536):
        size += len(chunk)
        if size > MAX_BYTES:
            raise ValueError("Resposta do feed excede 5 MB")
        chunks.append(chunk)
    return b"".join(chunks)


def parse_feed(raw: bytes) -> list[dict[str, str]]:
    """Lê RSS 2.0 ou Atom. DTD/entidades são recusadas (proteção contra XML malicioso)."""
    head = raw[:4096].lower()
    if b"<!doctype" in head or b"<!entity" in raw.lower():
        raise ValueError("Feed com DTD/entidades recusado por segurança")
    root = ET.fromstring(raw)
    strip = lambda tag: tag.rsplit("}", 1)[-1].lower()
    items = []
    for node in root.iter():
        if strip(node.tag) not in {"item", "entry"}:
            continue
        row: dict[str, str] = {}
        for child in node:
            tag = strip(child.tag)
            if tag == "link":
                href = child.attrib.get("href")
                if href and child.attrib.get("rel", "alternate") == "alternate":
                    row.setdefault("link", href)
                elif child.text:
                    row.setdefault("link", child.text.strip())
            elif tag == "source":
                row["outlet"] = (child.text or "").strip()
            elif tag in {"title", "description", "summary", "content", "pubdate", "published", "updated", "date"}:
                row.setdefault({"description": "summary", "content": "summary", "pubdate": "published",
                                "updated": "published", "date": "published"}.get(tag, tag), (child.text or "").strip())
        items.append(row)
    return items


def _rss_source(name: str, url: str) -> Callable[[requests.Session, str, int, int], list[dict]]:
    def fetch(session, term, days, timeout):
        rows = parse_feed(_get(session, url.format(q=quote_plus(term), days=days), timeout))
        out = []
        for r in rows:
            outlet = r.get("outlet", "")
            title = r.get("title", "")
            if not outlet and name == "google_news" and " - " in title:
                outlet = title.rsplit(" - ", 1)[1]
            out.append(article(term, name, title, r.get("link"), r.get("published"), outlet, r.get("summary", "")))
        return out
    return fetch


def _gdelt(session, term, days, timeout):
    query = f'"{term}"' if " " in term and not term.startswith('"') else term
    url = ("https://api.gdeltproject.org/api/v2/doc/doc?mode=artlist&format=json&sort=datedesc&maxrecords=100"
           f"&timespan={max(1, min(days, 90))}d&query={quote_plus(query)}")
    raw = _get(session, url, timeout)
    try:
        data = json.loads(raw.decode("utf-8", "replace") or "{}")
    except ValueError:
        return []  # GDELT responde texto puro quando a consulta é rejeitada
    return [article(term, "gdelt", a.get("title", ""), a.get("url"), a.get("seendate"), a.get("domain", ""),
                    "", a.get("language", ""), a.get("sourcecountry", "")) for a in data.get("articles") or []]


FETCHERS: dict[str, Callable] = {
    "google_news": _rss_source("google_news", "https://news.google.com/rss/search?q={q}+when:{days}d&hl=pt-BR&gl=BR&ceid=BR:pt-419"),
    "bing_news": _rss_source("bing_news", "https://www.bing.com/news/search?q={q}&format=rss&setlang=pt-BR"),
    "gdelt": _gdelt,
}


def _https_feed(url: str) -> str | None:
    url = (url or "").strip()
    return url if url.startswith("https://") and _safe_link(url) and urlparse(url).hostname else None


def custom_feeds() -> list[str]:
    """Feeds extras: os cadastrados no dashboard + os do .env (CTI_NEWS_FEEDS)."""
    import os
    urls = [f["url"] for f in list_feeds()]
    urls += [u for u in (_https_feed(x) for x in os.getenv("CTI_NEWS_FEEDS", "").split(",")) if u]
    return list(dict.fromkeys(urls))[:30]


def _custom(session, term, days, timeout):
    out = []
    for url in custom_feeds():
        try:
            rows = parse_feed(_get(session, url, timeout))
        except (requests.RequestException, ValueError, ET.ParseError):
            continue
        host = urlparse(url).hostname or url
        for r in rows:
            a = article(term, "custom", r.get("title", ""), r.get("link"), r.get("published"), host, r.get("summary", ""))
            if a and a["mentions_term"]:
                out.append(a)
    return out


FETCHERS["custom"] = _custom


def collect(term: str, days: int = 7, sources: list[str] | None = None, only_mentions: bool = True,
            session: requests.Session | None = None, save: bool = True) -> dict[str, Any]:
    """Busca o termo nas fontes, deduplica, classifica e (opcional) grava no histórico."""
    cfg = settings()
    if not cfg.external_lookups:
        raise PermissionError("Consultas externas desativadas. Defina CTI_EXTERNAL_LOOKUPS=true no .env e reinicie.")
    term = validate_term(term)
    days = max(1, min(90, int(days)))
    chosen = [s for s in (sources or list(FETCHERS)) if s in FETCHERS]
    if not chosen:
        raise ValueError("Nenhuma fonte válida selecionada.")
    session = session or requests.Session()
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    status, merged = {}, {}
    for name in chosen:
        try:
            rows = [r for r in FETCHERS[name](session, term, days, cfg.request_timeout) if r]
            status[name] = {"status": "ok", "count": len(rows)}
        except (requests.RequestException, ValueError, ET.ParseError) as exc:
            code = getattr(getattr(exc, "response", None), "status_code", None)
            status[name] = {"status": "error", "count": 0,
                            "error": f"HTTP {code}" if code else type(exc).__name__}
            continue
        for r in rows:
            if r["published"] and r["published"] < cutoff.isoformat():
                continue
            if only_mentions and not r["mentions_term"] and name != "gdelt":
                continue
            prev = merged.get(r["id"])
            if prev:
                prev["also_in"] = sorted(set(prev.get("also_in", [])) | {name})
            else:
                merged[r["id"]] = r
    articles = sorted(merged.values(), key=lambda a: a["published"] or "", reverse=True)
    new_ids = save_articles(articles) if save else set()
    for a in articles:
        a["new"] = a["id"] in new_ids
    if save and new_ids:
        from . import notify  # v2.4.0: 🆕 risco alto → notify (só se o administrador ligou o evento)
        notify.emit_safe("brand_high", notify.brand_items(articles, "notícias"), term)
    order = {"alto": 0, "médio": 1, "baixo": 2, "informativo": 3}
    return {"term": term, "days": days, "collected_at": utcnow(), "sources": status,
            "total": len(articles), "new": len(new_ids),
            "by_severity": {k: sum(1 for a in articles if a["severity"] == k) for k in order},
            "by_category": _count(c for a in articles for c in a["categories"]),
            "by_outlet": dict(sorted(_count(a["outlet"] or "—" for a in articles).items(), key=lambda kv: -kv[1])[:15]),
            "articles": articles}


def _count(values) -> dict[str, int]:
    out: dict[str, int] = {}
    for v in values:
        out[v] = out.get(v, 0) + 1
    return out


# ============================================================================ persistência
SCHEMA = """
CREATE TABLE IF NOT EXISTS news_terms (
 term TEXT PRIMARY KEY, created_at TEXT NOT NULL, last_run TEXT, days INTEGER NOT NULL DEFAULT 7
);
CREATE TABLE IF NOT EXISTS news_articles (
 id TEXT NOT NULL, term TEXT NOT NULL, first_seen TEXT NOT NULL, published TEXT, severity TEXT NOT NULL,
 data_json TEXT NOT NULL, PRIMARY KEY (id, term)
);
CREATE TABLE IF NOT EXISTS news_feeds (
 url TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_news_term_pub ON news_articles(term, published);
"""


def _conn():
    ctx = connection()
    conn = ctx.__enter__()
    conn.executescript(SCHEMA)
    return ctx, conn


def save_articles(articles: list[dict[str, Any]]) -> set[str]:
    if not articles:
        return set()
    ctx, conn = _conn()
    new = set()
    try:
        for a in articles:
            data = {k: v for k, v in a.items() if k != "new"}
            cur = conn.execute("INSERT OR IGNORE INTO news_articles(id,term,first_seen,published,severity,data_json) "
                               "VALUES (?,?,?,?,?,?)", (a["id"], a["term"], utcnow(), a["published"], a["severity"],
                                                         json.dumps(data, ensure_ascii=False)))
            if cur.rowcount:
                new.add(a["id"])
        conn.execute("UPDATE news_terms SET last_run=? WHERE term=?", (utcnow(), articles[0]["term"]))
    finally:
        ctx.__exit__(None, None, None)
    return new


def list_terms() -> list[dict[str, Any]]:
    ctx, conn = _conn()
    try:
        rows = conn.execute("SELECT t.term, t.created_at, t.last_run, t.days, "
                            "(SELECT COUNT(*) FROM news_articles a WHERE a.term=t.term) AS articles, "
                            "(SELECT COUNT(*) FROM news_articles a WHERE a.term=t.term AND a.severity IN ('alto','médio')) AS risky "
                            "FROM news_terms t ORDER BY t.term").fetchall()
    finally:
        ctx.__exit__(None, None, None)
    return [dict(r) for r in rows]


def add_term(term: str, days: int = 7) -> dict[str, Any]:
    term = validate_term(term)
    ctx, conn = _conn()
    try:
        if conn.execute("SELECT COUNT(*) FROM news_terms").fetchone()[0] >= 50:
            raise ValueError("Limite de 50 termos monitorados atingido.")
        conn.execute("INSERT OR IGNORE INTO news_terms(term,created_at,days) VALUES (?,?,?)",
                     (term, utcnow(), max(1, min(90, int(days)))))
    finally:
        ctx.__exit__(None, None, None)
    return {"term": term}


def remove_term(term: str, purge: bool = False) -> dict[str, Any]:
    ctx, conn = _conn()
    try:
        removed = conn.execute("DELETE FROM news_terms WHERE term=?", (term,)).rowcount
        if purge:
            conn.execute("DELETE FROM news_articles WHERE term=?", (term,))
    finally:
        ctx.__exit__(None, None, None)
    return {"removed": bool(removed)}


def history(term: str | None = None, severity: str | None = None, limit: int = 500) -> list[dict[str, Any]]:
    limit = max(1, min(5000, int(limit)))
    sql, args = "SELECT first_seen, data_json FROM news_articles WHERE 1=1", []
    if term:
        sql += " AND term=?"; args.append(term)
    if severity:
        sql += " AND severity=?"; args.append(severity)
    sql += " ORDER BY COALESCE(published, first_seen) DESC LIMIT ?"; args.append(limit)
    ctx, conn = _conn()
    try:
        rows = conn.execute(sql, args).fetchall()
    finally:
        ctx.__exit__(None, None, None)
    return [dict(json.loads(r["data_json"]), first_seen=r["first_seen"]) for r in rows]


def run_watchlist(session: requests.Session | None = None) -> dict[str, Any]:
    """Coleta notícias, redes sociais e sites novos de todos os nomes monitorados (agendador ou dashboard)."""
    from . import social
    results = []
    for t in list_terms():
        row: dict[str, Any] = {"term": t["term"]}
        try:
            r = collect(t["term"], t["days"], session=session)
            row.update(total=r["total"], new=r["new"], alto=r["by_severity"]["alto"], médio=r["by_severity"]["médio"])
        except (PermissionError, ValueError) as exc:
            row["error"] = str(exc)
        try:
            s = social.collect(t["term"], t["days"], session=session)["summary"]
            row.update(perfis=s["profiles"], sites=s["sites"], imitacoes=s["impersonation"], novos_social=s["new"])
        except (PermissionError, ValueError) as exc:
            row["erro_social"] = str(exc)
        try:
            from . import underground
            u = underground.collect(t["term"], max(t["days"], 30), session=session)["summary"]
            row.update(vazamentos=u["total"], vazamentos_alto=u["alto"], novos_vazamentos=u["new"])
        except (PermissionError, ValueError) as exc:
            row["erro_vazamentos"] = str(exc)
        results.append(row)
    return {"collected_at": utcnow(), "terms": results}


# ============================================================================ feeds extras pelo dashboard
def list_feeds() -> list[dict[str, Any]]:
    ctx, conn = _conn()
    try:
        rows = conn.execute("SELECT url, name, created_at FROM news_feeds ORDER BY name").fetchall()
    finally:
        ctx.__exit__(None, None, None)
    return [dict(r) for r in rows]


def add_feed(url: str, name: str = "") -> dict[str, Any]:
    clean = _https_feed(url)
    if not clean:
        raise ValueError("Informe a URL completa de um feed RSS/Atom em HTTPS.")
    name = _clean(name, 80) or (urlparse(clean).hostname or clean)
    ctx, conn = _conn()
    try:
        if conn.execute("SELECT COUNT(*) FROM news_feeds").fetchone()[0] >= 30:
            raise ValueError("Limite de 30 feeds extras atingido.")
        conn.execute("INSERT OR REPLACE INTO news_feeds(url,name,created_at) VALUES (?,?,?)", (clean, name, utcnow()))
    finally:
        ctx.__exit__(None, None, None)
    return {"url": clean, "name": name}


def remove_feed(url: str) -> dict[str, Any]:
    ctx, conn = _conn()
    try:
        removed = conn.execute("DELETE FROM news_feeds WHERE url=?", (url,)).rowcount
    finally:
        ctx.__exit__(None, None, None)
    return {"removed": bool(removed)}


def test_feed(url: str, session: requests.Session | None = None) -> dict[str, Any]:
    """Confere se a URL responde como feed válido antes de salvar."""
    clean = _https_feed(url)
    if not clean:
        raise ValueError("Informe a URL completa de um feed RSS/Atom em HTTPS.")
    if not settings().external_lookups:
        raise PermissionError("Consultas externas desativadas. Defina CTI_EXTERNAL_LOOKUPS=true no .env e reinicie.")
    try:
        items = parse_feed(_get(session or requests.Session(), clean, settings().request_timeout))
    except (requests.RequestException, ValueError, ET.ParseError) as exc:
        code = getattr(getattr(exc, "response", None), "status_code", None)
        return {"ok": False, "error": f"HTTP {code}" if code else "não é um feed RSS/Atom válido ou está inacessível"}
    return {"ok": True, "items": len(items), "sample": [_clean(i.get("title"), 120) for i in items[:3]]}
