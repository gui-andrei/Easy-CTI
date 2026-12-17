"""Alertas oficiais e contexto da internet (v1.9.0).

* Alertas de CERTs e órgãos: CERT.br, CTIR Gov (GSI), CISC Gov.br, CERT-EU e os CVEs críticos do cve.now.
  Cada fonte é lida como RSS/Atom/JSON Feed quando disponível; páginas sem feed são lidas como lista de links.
  Os endereços podem ser ajustados no .env (CTI_ALERT_URL_<FONTE>).
* Contexto da internet: quedas de conectividade por país (IODA) e anotações de quedas e ataques do
  Cloudflare Radar (exige token gratuito CLOUDFLARE_API_TOKEN no cofre).
Somente leitura; nada é enviado.
"""
from __future__ import annotations

import html
import json
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urljoin, urlparse
from xml.etree import ElementTree as ET

import requests

from . import news, social
from .config import settings
from .db import utcnow

ALERT_SOURCES = {
    "certbr": {"label": "CERT.br", "url": "https://www.cert.br/rss/certbr-rss.xml", "lang": "pt"},
    "ctir": {"label": "CTIR Gov (GSI)", "url": "https://www.gov.br/gsi/pt-br/assuntos/ctir/alertas/{year}", "lang": "pt",
             "match": r"ALERTA\s+\d+/\d{4}|vulnerabilidade"},
    "cisc": {"label": "CISC Gov.br", "url": "https://www.gov.br/cisc/pt-br", "lang": "pt",
             "match": r"alerta|vulnerabilidade|boletim|golpe|cve-\d{4}|explora|zero-day|ransomware|campanha"},
    "certeu": {"label": "CERT-EU", "url": "https://cert.europa.eu/publications/security-advisories-rss", "lang": "en"},
    "cvenow": {"label": "cve.now (CVEs críticos)", "url": "https://cve.now/feed?filter=critical&format=json", "lang": "en"},
}


def source_url(key: str) -> str:
    url = os.getenv(f"CTI_ALERT_URL_{key.upper()}", "").strip() or ALERT_SOURCES[key]["url"]
    return url.replace("{year}", str(datetime.now(timezone.utc).year))


def _links_from_html(raw: str, base: str, pattern: str) -> list[dict]:
    out, seen = [], set()
    rx = re.compile(pattern or ".", re.I)
    for href, text in re.findall(r'<a\s[^>]*href="([^"#]+)"[^>]*>(.*?)</a>', raw, flags=re.S | re.I):
        title = news._clean(html.unescape(re.sub(r"<[^>]+>", " ", text)), 300)
        if len(title) < 12 or not rx.search(title):
            continue
        link = urljoin(base, html.unescape(href))
        if urlparse(link).scheme not in {"http", "https"} or link in seen:
            continue
        seen.add(link)
        out.append({"title": title, "link": link, "published": None, "summary": ""})
    return out[:40]


def _parse(raw: bytes, base: str, pattern: str | None) -> list[dict]:
    text = raw.decode("utf-8", "replace").lstrip()
    if text.startswith("{"):
        data = json.loads(text)
        return [{"title": news._clean(i.get("title") or i.get("id"), 300), "link": i.get("url") or i.get("external_url"),
                 "published": i.get("date_published") or i.get("date_modified"),
                 "summary": news._clean(i.get("summary") or i.get("content_text") or "", 500)}
                for i in (data.get("items") or [])[:50] if isinstance(i, dict)]
    if text.startswith("<?xml") or "<rss" in text[:500] or "<feed" in text[:500]:
        return [{"title": news._clean(r.get("title"), 300), "link": r.get("link"), "published": r.get("published"),
                 "summary": news._clean(r.get("summary"), 500)} for r in news.parse_feed(raw)][:50]
    return _links_from_html(text, base, pattern or "")


def fetch_alerts(sources: list[str] | None = None, session: requests.Session | None = None) -> dict[str, Any]:
    cfg = settings()
    if not cfg.external_lookups:
        raise PermissionError("Consultas externas desativadas. Defina CTI_EXTERNAL_LOOKUPS=true no .env e reinicie.")
    session = session or requests.Session()
    chosen = [s for s in (sources or list(ALERT_SOURCES)) if s in ALERT_SOURCES] or list(ALERT_SOURCES)
    status, items = {}, []
    for key in chosen:
        url = source_url(key)
        try:
            raw = news._get(session, url, cfg.request_timeout)
            rows = _parse(raw, url, ALERT_SOURCES[key].get("match"))
            status[key] = {"status": "ok", "count": len(rows), "url": url}
        except (requests.RequestException, ValueError, ET.ParseError, json.JSONDecodeError) as exc:
            code = getattr(getattr(exc, "response", None), "status_code", None)
            status[key] = {"status": "error", "count": 0, "url": url, "error": f"HTTP {code}" if code else type(exc).__name__}
            continue
        for r in rows:
            if not r.get("title"):
                continue
            risk = news.classify(f"{r['title']} {r.get('summary', '')}")
            cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", f"{r['title']} {r.get('summary', '')}", re.I)))
            crit = bool(re.search(r"cr[ií]tic|critical|explora|exploited|zero-day|kev", f"{r['title']} {r.get('summary', '')}", re.I))
            items.append({"source": key, "source_label": ALERT_SOURCES[key]["label"], "title": r["title"],
                          "link": news._safe_link(r.get("link")), "published": news._date(r.get("published")) if r.get("published") else None,
                          "summary": r.get("summary", ""), "cves": [c.upper() for c in cves][:10],
                          "severity": "alto" if crit else ("médio" if risk["severity"] in ("alto", "médio") else "baixo")})
    items.sort(key=lambda i: i.get("published") or "", reverse=True)
    techs = []
    try:
        from .underground import list_tech
        techs = [t["name"] for t in list_tech()]
    except Exception:
        pass
    for i in items:
        blob = news._plain(f"{i['title']} {i['summary']}")
        i["technologies"] = [t for t in techs if all(w in blob for w in news._plain(t).split()[:2])]
    return {"collected_at": utcnow(), "sources": status, "total": len(items),
            "summary": {"alto": sum(i["severity"] == "alto" for i in items),
                        "com_tecnologia": sum(bool(i["technologies"]) for i in items),
                        "cves": len({c for i in items for c in i["cves"]})},
            "items": items[:300]}


# ============================================================================ contexto da internet
def _ioda(session, country: str, days: int, timeout: int) -> list[dict]:
    until = int(datetime.now(timezone.utc).timestamp())
    since = until - days * 86400
    url = (f"https://api.ioda.inetintel.cc.gatech.edu/v2/outages/events?entityType=country&entityCode={country}"
           f"&from={since}&until={until}&limit=100")
    data = social._json(session, url, max(timeout, 30))
    rows = data.get("data") if isinstance(data, dict) else data
    out = []
    for e in rows or []:
        if not isinstance(e, dict):
            continue
        start = e.get("from") or e.get("start") or e.get("time")
        dur = e.get("duration") or ((e.get("until") or 0) - (start or 0) if isinstance(start, (int, float)) else None)
        ent = e.get("location") or e.get("entity") or {}
        out.append({"source": "IODA", "start": social._ts(start) if isinstance(start, (int, float)) else news._date(str(start)),
                    "duration_min": round(dur / 60) if isinstance(dur, (int, float)) and dur else None,
                    "where": news._clean((ent.get("name") if isinstance(ent, dict) else ent) or country, 120),
                    "detail": news._clean(e.get("method") or e.get("datasource") or "", 80),
                    "score": e.get("score"), "link": f"https://ioda.inetintel.cc.gatech.edu/country/{country}"})
    return out[:100]


def _cloudflare(session, country: str, days: int, timeout: int, token: str) -> dict[str, Any]:
    h = {"Authorization": f"Bearer {token}"}
    base = "https://api.cloudflare.com/client/v4/radar"
    rng = f"{min(days, 52 * 7)}d" if days <= 28 else "28d"
    outages = social._json(session, f"{base}/annotations/outages?location={country}&dateRange={rng}&limit=50&format=json", timeout, h)
    rows = []
    for a in ((outages or {}).get("result") or {}).get("annotations", []) or []:
        rows.append({"source": "Cloudflare Radar", "start": news._date(a.get("startDate")), "duration_min": None,
                     "where": ", ".join(a.get("locations") or []) or country,
                     "detail": news._clean(f"{a.get('outage', {}).get('outageCause', '')} {a.get('description') or ''}", 200),
                     "score": None, "link": news._safe_link(a.get("linkedUrl")) or "https://radar.cloudflare.com/outage-center"})
    attacks = {}
    try:
        l3 = social._json(session, f"{base}/attacks/layer3/summary/protocol?location={country}&dateRange={rng}&format=json", timeout, h)
        attacks["layer3_protocol"] = ((l3 or {}).get("result") or {}).get("summary_0") or {}
        l7 = social._json(session, f"{base}/attacks/layer7/summary/mitigation_product?location={country}&dateRange={rng}&format=json", timeout, h)
        attacks["layer7_mitigation"] = ((l7 or {}).get("result") or {}).get("summary_0") or {}
    except (requests.RequestException, ValueError):
        attacks["error"] = "resumo de ataques indisponível"
    return {"outages": rows, "attacks": attacks}


def internet_context(country: str = "BR", days: int = 7, session: requests.Session | None = None) -> dict[str, Any]:
    cfg = settings()
    if not cfg.external_lookups:
        raise PermissionError("Consultas externas desativadas. Defina CTI_EXTERNAL_LOOKUPS=true no .env e reinicie.")
    country = (country or "BR").upper()
    if not re.fullmatch(r"[A-Z]{2}", country):
        raise ValueError("Informe o país com 2 letras (ex.: BR).")
    days = max(1, min(28, int(days)))
    session = session or requests.Session()
    status, events, attacks = {}, [], {}
    try:
        ev = _ioda(session, country, days, cfg.request_timeout)
        events += ev; status["ioda"] = {"status": "ok", "count": len(ev)}
    except (requests.RequestException, ValueError) as exc:
        code = getattr(getattr(exc, "response", None), "status_code", None)
        status["ioda"] = {"status": "error", "count": 0, "error": f"HTTP {code}" if code else type(exc).__name__}
    token = social._key("CLOUDFLARE_API_TOKEN")
    if not token:
        status["cloudflare"] = {"status": "not_configured", "count": 0, "error": "cadastre CLOUDFLARE_API_TOKEN no cofre"}
    else:
        try:
            cf = _cloudflare(session, country, days, cfg.request_timeout, token)
            events += cf["outages"]; attacks = cf["attacks"]
            status["cloudflare"] = {"status": "ok", "count": len(cf["outages"])}
        except (requests.RequestException, ValueError) as exc:
            code = getattr(getattr(exc, "response", None), "status_code", None)
            status["cloudflare"] = {"status": "error", "count": 0, "error": f"HTTP {code}" if code else type(exc).__name__}
    events.sort(key=lambda e: e.get("start") or "", reverse=True)
    return {"country": country, "days": days, "collected_at": utcnow(), "sources": status, "events": events, "attacks": attacks}
