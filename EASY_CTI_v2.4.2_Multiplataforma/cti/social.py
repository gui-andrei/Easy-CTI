"""Monitoramento de redes sociais e de páginas novas com o nome monitorado.

Procura, para um nome (empresa, marca, produto ou executivo):

* **Perfis e páginas** que usam o nome: Bluesky, Mastodon, Reddit (comunidades e usuários),
  GitHub (usuários e organizações), YouTube (canais, com chave) e Instagram, Facebook, TikTok,
  LinkedIn e X via Brave Search (com chave).
* **Publicações** que citam o nome: Reddit e YouTube (com chave), classificadas por risco.
* **Sites novos** com o nome no domínio, pelos certificados TLS emitidos (crt.sh, Certificate
  Transparency) — sinal clássico de phishing e de sites falsos.

Cada perfil, página ou site é comparado com a lista de perfis oficiais cadastrados no
dashboard; o que não é oficial e usa o nome vira "possível imitação". O que aparece pela
primeira vez é marcado como novo (a primeira varredura de um nome forma a linha de base).
Somente o nome pesquisado sai da máquina; nada é publicado nem enviado às redes.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timedelta, timezone
from difflib import SequenceMatcher
from typing import Any, Callable
from urllib.parse import quote, quote_plus, urlparse

import requests

from . import news
from .config import settings
from .db import connection, utcnow

SOURCES = {
    "bluesky": ("Bluesky", None), "mastodon": ("Mastodon", None), "reddit": ("Reddit", None),
    "github": ("GitHub", None), "youtube": ("YouTube", "YOUTUBE_API_KEY"),
    "web_social": ("Instagram, Facebook, TikTok, LinkedIn e X (Brave Search)", "BRAVE_SEARCH_API_KEY"),
    "crtsh": ("Sites novos (certificados TLS · crt.sh)", None),
    "certspotter": ("Certificados dos domínios oficiais (Cert Spotter)", None),
}
SOCIAL_SITES = {"instagram.com": "Instagram", "facebook.com": "Facebook", "tiktok.com": "TikTok",
                "linkedin.com": "LinkedIn", "x.com": "X"}
RISKY_DOMAIN_WORDS = ("login", "secure", "seguro", "conta", "account", "verify", "verifica", "pagamento", "payment",
                      "boleto", "pix", "suporte", "support", "senha", "password", "atualiza", "update", "promo", "premio",
                      "sorteio", "cliente", "portal", "webmail", "sso", "rh", "vagas")
MAX_ITEMS = 300


# ============================================================================ utilitários
def norm(text: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", news._plain(str(text or "")))


def _ts(value: Any) -> str | None:
    if isinstance(value, (int, float)) and value > 0:
        return datetime.fromtimestamp(value, timezone.utc).isoformat()
    return news._date(value) if isinstance(value, str) else None


def _key(name: str | None) -> str:
    if not name:
        return ""
    from .vault import get_runtime_secret
    return get_runtime_secret(name) or ""


def _json(session: requests.Session, url: str, timeout: int, headers: dict | None = None) -> Any:
    resp = session.get(url, timeout=timeout, headers={"User-Agent": news.USER_AGENT, "Accept": "application/json",
                                                       **(headers or {})}, stream=True)
    resp.raise_for_status()
    size, chunks = 0, []
    for chunk in resp.iter_content(65536):
        size += len(chunk)
        if size > news.MAX_BYTES:
            raise ValueError("Resposta excede 5 MB")
        chunks.append(chunk)
    return json.loads(b"".join(chunks).decode("utf-8", "replace") or "null")


def _item(kind: str, platform: str, url: str | None, handle: str = "", name: str = "", text: str = "",
          created: Any = None, extra: dict | None = None) -> dict[str, Any]:
    link = news._safe_link(url)
    ident = f"{kind}|{platform}|{(handle or link or name).lower()}"
    return {"id": hashlib.sha256(ident.encode()).hexdigest()[:24], "kind": kind, "platform": platform,
            "handle": news._clean(handle, 120), "name": news._clean(name, 200), "text": news._clean(text, 500),
            "link": link, "created_at": _ts(created), **(extra or {})}


# ============================================================================ coletores
def _bluesky(session, term, days, timeout):
    data = _json(session, f"https://api.bsky.app/xrpc/app.bsky.actor.searchActors?q={quote_plus(term)}&limit=50", timeout)
    return [_item("profile", "Bluesky", f"https://bsky.app/profile/{a.get('handle')}", "@" + str(a.get("handle", "")),
                  a.get("displayName", ""), a.get("description", ""), a.get("createdAt"))
            for a in (data or {}).get("actors", []) if a.get("handle")]


def _mastodon(session, term, days, timeout):
    out = []
    instances = [i.strip() for i in os.getenv("CTI_MASTODON_INSTANCES", "mastodon.social").split(",") if i.strip()][:5]
    for inst in instances:
        if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", inst.lower()):
            continue
        data = _json(session, f"https://{inst}/api/v2/search?type=accounts&limit=40&q={quote_plus(term)}", timeout)
        out += [_item("profile", "Mastodon", a.get("url"), "@" + str(a.get("acct", "")), a.get("display_name", ""),
                      a.get("note", ""), a.get("created_at"), {"followers": a.get("followers_count")})
                for a in (data or {}).get("accounts", [])]
    return out


def _reddit(session, term, days, timeout):
    window = "day" if days <= 1 else "week" if days <= 7 else "month" if days <= 31 else "year"
    base, q = "https://www.reddit.com", quote_plus(term)
    out = []
    posts = _json(session, f"{base}/search.json?q={q}&sort=new&t={window}&limit=50&raw_json=1", timeout)
    for c in (posts or {}).get("data", {}).get("children", []):
        d = c.get("data", {})
        out.append(_item("post", "Reddit", base + str(d.get("permalink", "")), "u/" + str(d.get("author", "")),
                         d.get("title", ""), f"{d.get('title', '')} {d.get('selftext', '')}", d.get("created_utc"),
                         {"community": d.get("subreddit_name_prefixed")}))
    subs = _json(session, f"{base}/subreddits/search.json?q={q}&limit=25&raw_json=1", timeout)
    for c in (subs or {}).get("data", {}).get("children", []):
        d = c.get("data", {})
        out.append(_item("profile", "Reddit", base + str(d.get("url", "")), str(d.get("display_name_prefixed", "")),
                         d.get("title", ""), d.get("public_description", ""), d.get("created_utc"),
                         {"followers": d.get("subscribers")}))
    users = _json(session, f"{base}/users/search.json?q={q}&limit=25&raw_json=1", timeout)
    for c in (users or {}).get("data", {}).get("children", []):
        d = c.get("data", {})
        out.append(_item("profile", "Reddit", f"{base}/user/{d.get('name')}/", "u/" + str(d.get("name", "")),
                         (d.get("subreddit") or {}).get("title", ""), (d.get("subreddit") or {}).get("public_description", ""),
                         d.get("created_utc")))
    return out


def _github(session, term, days, timeout):
    data = _json(session, f"https://api.github.com/search/users?per_page=30&q={quote_plus(term + ' in:login in:name')}",
                 timeout, {"Accept": "application/vnd.github+json"})
    return [_item("profile", "GitHub", u.get("html_url"), str(u.get("login", "")), "",
                  "organização" if u.get("type") == "Organization" else "usuário")
            for u in (data or {}).get("items", [])]


def _youtube(session, term, days, timeout):
    key = _key("YOUTUBE_API_KEY")
    if not key:
        raise LookupError("sem chave")
    base = "https://www.googleapis.com/youtube/v3/search?part=snippet&maxResults=25"
    after = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    out = []
    chans = _json(session, f"{base}&type=channel&q={quote_plus(term)}&key={quote(key)}", timeout)
    for it in (chans or {}).get("items", []):
        sn, cid = it.get("snippet", {}), (it.get("id") or {}).get("channelId", "")
        out.append(_item("profile", "YouTube", f"https://www.youtube.com/channel/{cid}", sn.get("channelTitle", cid),
                         sn.get("title", ""), sn.get("description", ""), sn.get("publishedAt")))
    vids = _json(session, f"{base}&type=video&order=date&publishedAfter={after}&q={quote_plus(term)}&key={quote(key)}", timeout)
    for it in (vids or {}).get("items", []):
        sn, vid = it.get("snippet", {}), (it.get("id") or {}).get("videoId", "")
        out.append(_item("post", "YouTube", f"https://www.youtube.com/watch?v={vid}", sn.get("channelTitle", ""),
                         sn.get("title", ""), f"{sn.get('title', '')} {sn.get('description', '')}", sn.get("publishedAt")))
    return out


def _web_social(session, term, days, timeout):
    key = _key("BRAVE_SEARCH_API_KEY")
    if not key:
        raise LookupError("sem chave")
    fresh = "pd" if days <= 1 else "pw" if days <= 7 else "pm" if days <= 31 else "py"
    out = []
    for site, label in SOCIAL_SITES.items():
        q = quote_plus(f'"{term}" site:{site}')
        data = _json(session, f"https://api.search.brave.com/res/v1/web/search?q={q}&count=20&freshness={fresh}",
                     timeout, {"X-Subscription-Token": key})
        for r in ((data or {}).get("web") or {}).get("results", []):
            url = r.get("url", "")
            parts = [p for p in urlparse(url).path.split("/") if p]
            is_profile = len(parts) == 1 or (label == "LinkedIn" and len(parts) == 2 and parts[0] in {"company", "in"})
            handle = ("/".join(parts[:2]) if label == "LinkedIn" else (parts[0] if parts else ""))
            out.append(_item("profile" if is_profile else "post", label, url, handle, r.get("title", ""),
                             r.get("description", ""), r.get("page_age")))
    return out


def _crtsh(session, term, days, timeout):
    label = norm(term)
    if len(label) < 4:
        raise ValueError("nome curto demais para busca de domínios (mínimo 4 letras)")
    rows = _json(session, f"https://crt.sh/?q={quote('%' + label + '%')}&output=json&exclude=expired", max(timeout, 30))
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    seen: dict[str, dict] = {}
    for r in rows or []:
        nb = str(r.get("not_before", "")).replace(" ", "T")
        issued = _ts(nb if nb.endswith("Z") else nb + "Z") if nb else None
        if issued and issued < cutoff:
            continue
        for name in str(r.get("name_value", "")).lower().split("\n"):
            name = name.strip().lstrip("*.")
            if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", name) or label not in norm(name.rsplit(".", 1)[0]):
                continue
            if name not in seen or (issued or "") < (seen[name].get("created_at") or "~"):
                seen[name] = _item("site", "Certificado TLS", f"https://{name}", name, name,
                                   news._clean(r.get("issuer_name", ""), 160), issued)
    return list(seen.values())[:MAX_ITEMS]


def _certspotter(session, term, days, timeout):
    """Certificados emitidos para os domínios oficiais e subdomínios (detecta emissões não autorizadas)."""
    domains = [social_dom for social_dom in (_official_key(o["value"]) for o in list_official(term))
               if re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", social_dom)][:5]
    if not domains:
        raise LookupError("cadastre os domínios oficiais do nome")
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    out = []
    for dom in domains:
        rows = _json(session, f"https://api.certspotter.com/v1/issuances?domain={quote(dom)}&include_subdomains=true"
                              f"&expand=dns_names&expand=issuer", timeout)
        for r in rows or []:
            issued = _ts(r.get("not_before"))
            if issued and issued < cutoff:
                continue
            names = [n.lstrip("*.") for n in (r.get("dns_names") or [])][:20]
            issuer = (r.get("issuer") or {}).get("friendly_name") or (r.get("issuer") or {}).get("name") or ""
            out.append(_item("site", "Cert Spotter", f"https://sslmate.com/certspotter/", names[0] if names else dom,
                             ", ".join(names), f"emissor: {news._clean(issuer, 120)}", issued, {"certificate_id": str(r.get("id", ""))[:40],
                                                                                                "official_domain": dom}))
    return out[:MAX_ITEMS]


FETCHERS: dict[str, Callable] = {"bluesky": _bluesky, "mastodon": _mastodon, "reddit": _reddit, "github": _github,
                                 "youtube": _youtube, "web_social": _web_social, "crtsh": _crtsh,
                                 "certspotter": _certspotter}


# ============================================================================ análise
def _official_key(value: str) -> str:
    v = (value or "").strip().lower()
    v = re.sub(r"^https?://", "", v)
    v = re.sub(r"^(www\.|m\.)", "", v).rstrip("/")
    return v.lstrip("@")


def is_official(item: dict, official: list[str]) -> bool:
    keys = {_official_key(o) for o in official if o}
    cands = {_official_key(item.get("link") or ""), _official_key(item.get("handle") or "")}
    if item["kind"] == "site":
        host = _official_key(item.get("handle") or "")
        return any(host == k or host.endswith("." + k) for k in keys)
    return bool(cands & keys)


def uses_name(term: str, item: dict) -> bool:
    t = norm(term)
    if not t:
        return False
    for field in (item.get("handle"), item.get("name")):
        n = norm(field)
        if not n:
            continue
        if t in n or SequenceMatcher(None, t, n).ratio() >= 0.8:
            return True
    return False


def analyse(term: str, item: dict, official: list[str], days: int, known: set[str], baseline: bool) -> dict | None:
    item = dict(item, term=term)
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    item["new"] = (not baseline) and item["id"] not in known
    item["recent"] = bool(item.get("created_at") and item["created_at"] >= cutoff)
    item["official"] = is_official(item, official)
    flags = []
    if item["kind"] == "post":
        if not news._matches(term, item.get("name", ""), item.get("text", "")):
            return None
        if item.get("created_at") and item["created_at"] < cutoff:
            return None
        risk = news.classify(item.get("text", ""))
        item.update(categories=risk["categories"], keywords=risk["keywords"], severity=risk["severity"])
        if item["official"]:
            item["severity"] = "informativo"
    elif item.get("official_domain"):
        item.update(impersonation=False, official=False, severity="baixo" if not item["new"] else "médio",
                    flags=["certificado novo em domínio oficial — confirmar se foi emitido pela sua equipe"]
                          + (["novo"] if item["new"] else []))
    else:
        mention = news._matches(term, item.get("handle", ""), item.get("name", ""), item.get("text", ""))
        named = uses_name(term, item)
        if not (mention or named):
            return None
        item["impersonation"] = named and not item["official"]
        if item["official"]:
            flags.append("oficial")
        if item["impersonation"]:
            flags.append("possível imitação")
        if item["recent"]:
            flags.append("criado recentemente")
        if item["new"]:
            flags.append("novo")
        if item["kind"] == "site" and not item["official"]:
            words = [w for w in RISKY_DOMAIN_WORDS if w in (item.get("handle") or "")]
            if words:
                flags.append("palavras de phishing: " + ", ".join(words[:3]))
        if item["official"]:
            sev = "informativo"
        elif item["impersonation"] and (item["recent"] or item["new"] or any(f.startswith("palavras") for f in flags)):
            sev = "alto"
        elif item["impersonation"]:
            sev = "médio"
        else:
            sev = "baixo"
        item.update(flags=flags, severity=sev)
    return item


def collect(term: str, days: int = 7, sources: list[str] | None = None,
            session: requests.Session | None = None, save: bool = True) -> dict[str, Any]:
    cfg = settings()
    if not cfg.external_lookups:
        raise PermissionError("Consultas externas desativadas. Defina CTI_EXTERNAL_LOOKUPS=true no .env e reinicie.")
    term = news.validate_term(term)
    days = max(1, min(90, int(days)))
    chosen = [s for s in (sources or list(FETCHERS)) if s in FETCHERS]
    if not chosen:
        raise ValueError("Nenhuma fonte válida selecionada.")
    session = session or requests.Session()
    official = [o["value"] for o in list_official(term)]
    known = _known_ids(term)
    baseline = not known
    status, merged = {}, {}
    for name in chosen:
        try:
            raw = FETCHERS[name](session, term, days, cfg.request_timeout)
            status[name] = {"status": "ok", "count": len(raw)}
        except LookupError:
            status[name] = {"status": "not_configured", "count": 0, "error": f"cadastre {SOURCES[name][1]} no cofre"}
            continue
        except (requests.RequestException, ValueError) as exc:
            code = getattr(getattr(exc, "response", None), "status_code", None)
            status[name] = {"status": "error", "count": 0,
                            "error": f"HTTP {code}" if code else (str(exc)[:120] if isinstance(exc, ValueError) else type(exc).__name__)}
            continue
        for it in raw:
            res = analyse(term, it, official, days, known, baseline)
            if res and res["id"] not in merged:
                merged[res["id"]] = res
    items = list(merged.values())[:MAX_ITEMS * 2]
    order = {"alto": 0, "médio": 1, "baixo": 2, "informativo": 3}
    items.sort(key=lambda i: (order.get(i["severity"], 9), not i.get("new"), i.get("created_at") or ""))
    if save:
        _save(term, items)
        from . import notify  # v2.4.0: 🆕 risco alto → notify (só se o administrador ligou o evento)
        notify.emit_safe("brand_high", notify.brand_items(items, "redes sociais"), term)
    profiles = [i for i in items if i["kind"] == "profile"]
    sites = [i for i in items if i["kind"] == "site"]
    posts = sorted([i for i in items if i["kind"] == "post"], key=lambda i: i.get("created_at") or "", reverse=True)
    return {"term": term, "days": days, "collected_at": utcnow(), "baseline": baseline, "sources": status,
            "summary": {"profiles": len(profiles), "sites": len(sites), "posts": len(posts),
                        "new": sum(1 for i in items if i.get("new")),
                        "impersonation": sum(1 for i in items if i.get("impersonation")),
                        "alto": sum(1 for i in items if i["severity"] == "alto"),
                        "médio": sum(1 for i in items if i["severity"] == "médio"),
                        "official": sum(1 for i in items if i.get("official"))},
            "by_platform": news._count(i["platform"] for i in items),
            "profiles": profiles, "sites": sites, "posts": posts}


def configured_sources() -> dict[str, Any]:
    out = {}
    for name, (label, secret) in SOURCES.items():
        out[name] = {"label": label, "key": secret, "configured": True if not secret else bool(_key(secret))}
    return out


def test_key(name: str, key: str, session: requests.Session | None = None) -> None:
    """Valida as chaves opcionais (YouTube Data API e Brave Search API)."""
    session = session or requests.Session()
    timeout = settings().request_timeout
    if name == "YOUTUBE_API_KEY":
        _json(session, f"https://www.googleapis.com/youtube/v3/search?part=snippet&maxResults=1&type=channel&q=test&key={quote(key)}", timeout)
    elif name == "GITHUB_TOKEN":
        _json(session, "https://api.github.com/rate_limit", timeout, {"Authorization": f"Bearer {key}"})
    elif name == "BRAVE_SEARCH_API_KEY":
        _json(session, "https://api.search.brave.com/res/v1/web/search?q=test&count=1", timeout,
              {"X-Subscription-Token": key})
    else:
        raise ValueError("Teste não disponível")


# ============================================================================ persistência
SCHEMA = """
CREATE TABLE IF NOT EXISTS social_items (
 id TEXT NOT NULL, term TEXT NOT NULL, kind TEXT NOT NULL, platform TEXT NOT NULL, first_seen TEXT NOT NULL,
 severity TEXT NOT NULL, data_json TEXT NOT NULL, PRIMARY KEY (id, term)
);
CREATE TABLE IF NOT EXISTS social_official (
 term TEXT NOT NULL, value TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY (term, value)
);
"""


def _conn():
    ctx = connection()
    conn = ctx.__enter__()
    conn.executescript(SCHEMA)
    return ctx, conn


def _known_ids(term: str) -> set[str]:
    ctx, conn = _conn()
    try:
        return {r[0] for r in conn.execute("SELECT id FROM social_items WHERE term=?", (term,))}
    finally:
        ctx.__exit__(None, None, None)


def _save(term: str, items: list[dict]) -> None:
    ctx, conn = _conn()
    try:
        for i in items:
            data = json.dumps({k: v for k, v in i.items() if k != "new"}, ensure_ascii=False)
            conn.execute("INSERT OR IGNORE INTO social_items(id,term,kind,platform,first_seen,severity,data_json) "
                         "VALUES (?,?,?,?,?,?,?)", (i["id"], term, i["kind"], i["platform"], utcnow(), i["severity"], data))
            conn.execute("UPDATE social_items SET severity=?, data_json=? WHERE id=? AND term=?",
                         (i["severity"], data, i["id"], term))
    finally:
        ctx.__exit__(None, None, None)


def history(term: str | None = None, kind: str | None = None, limit: int = 1000) -> list[dict[str, Any]]:
    sql, args = "SELECT first_seen, data_json FROM social_items WHERE 1=1", []
    if term:
        sql += " AND term=?"; args.append(term)
    if kind in {"profile", "site", "post"}:
        sql += " AND kind=?"; args.append(kind)
    sql += " ORDER BY first_seen DESC LIMIT ?"; args.append(max(1, min(5000, int(limit))))
    ctx, conn = _conn()
    try:
        rows = conn.execute(sql, args).fetchall()
    finally:
        ctx.__exit__(None, None, None)
    return [dict(json.loads(r["data_json"]), first_seen=r["first_seen"]) for r in rows]


def list_official(term: str | None = None) -> list[dict[str, Any]]:
    ctx, conn = _conn()
    try:
        if term:
            rows = conn.execute("SELECT term, value, created_at FROM social_official WHERE term=? ORDER BY value", (term,))
        else:
            rows = conn.execute("SELECT term, value, created_at FROM social_official ORDER BY term, value")
        return [dict(r) for r in rows.fetchall()]
    finally:
        ctx.__exit__(None, None, None)


def add_official(term: str, value: str) -> dict[str, Any]:
    term = news.validate_term(term)
    value = (value or "").strip()
    if not (2 <= len(value) <= 300) or any(ord(c) < 32 for c in value):
        raise ValueError("Informe a URL, o @perfil ou o domínio oficial (até 300 caracteres).")
    ctx, conn = _conn()
    try:
        if conn.execute("SELECT COUNT(*) FROM social_official WHERE term=?", (term,)).fetchone()[0] >= 100:
            raise ValueError("Limite de 100 perfis oficiais por nome.")
        conn.execute("INSERT OR IGNORE INTO social_official(term,value,created_at) VALUES (?,?,?)", (term, value, utcnow()))
        for r in conn.execute("SELECT id, data_json FROM social_items WHERE term=?", (term,)).fetchall():
            d = json.loads(r["data_json"])
            if d.get("kind") != "post" and is_official(d, [value]):
                d.update(official=True, impersonation=False, severity="informativo",
                         flags=["oficial"] + [f for f in d.get("flags", []) if f not in {"oficial", "possível imitação"}])
                conn.execute("UPDATE social_items SET severity='informativo', data_json=? WHERE id=? AND term=?",
                             (json.dumps(d, ensure_ascii=False), r["id"], term))
    finally:
        ctx.__exit__(None, None, None)
    return {"term": term, "value": value}


def remove_official(term: str, value: str) -> dict[str, Any]:
    ctx, conn = _conn()
    try:
        n = conn.execute("DELETE FROM social_official WHERE term=? AND value=?", (term, value)).rowcount
    finally:
        ctx.__exit__(None, None, None)
    return {"removed": bool(n)}
