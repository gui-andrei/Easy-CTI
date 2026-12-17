"""Redes sociais, perfis/páginas novas e sites novos (v1.5.0)."""
import json
import pytest
import requests
from cti import social, news
from cti import vault

BSKY = {"actors": [
    {"handle": "exemplomarca.bsky.social", "displayName": "Exemplomarca Oficial", "createdAt": "2020-01-01T00:00:00Z"},
    {"handle": "exemplomarca-suporte.bsky.social", "displayName": "Exemplomarca Suporte", "createdAt": "2026-12-05T10:00:00Z"},
    {"handle": "fulano.bsky.social", "displayName": "Fulano", "description": "trabalho com refrigeração"}]}
MASTO = {"accounts": [{"acct": "exemplomarca@mastodon.social", "display_name": "Exemplo Marca", "url": "https://mastodon.social/@exemplomarca",
                       "created_at": "2026-12-06T00:00:00.000Z", "followers_count": 3}]}
REDDIT_POSTS = {"data": {"children": [
    {"data": {"title": "Golpe usando o nome da Exemplomarca no Pix", "selftext": "", "permalink": "/r/golpes/1",
              "author": "user1", "created_utc": 1796428800, "subreddit_name_prefixed": "r/golpes"}},
    {"data": {"title": "Outra coisa", "selftext": "nada", "permalink": "/r/x/2", "author": "u2", "created_utc": 1796428800}}]}}
REDDIT_SUBS = {"data": {"children": [{"data": {"display_name_prefixed": "r/exemplomarca", "title": "Exemplomarca",
                                               "url": "/r/exemplomarca/", "created_utc": 1796428800, "subscribers": 10}}]}}
REDDIT_USERS = {"data": {"children": []}}
GH = {"items": [{"login": "exemplomarca-dev", "html_url": "https://github.com/exemplomarca-dev", "type": "Organization"},
                {"login": "zzz", "html_url": "https://github.com/zzz", "type": "User"}]}
YT_CH = {"items": [{"id": {"channelId": "UC1"}, "snippet": {"title": "Exemplomarca Brasil", "channelTitle": "Exemplomarca Brasil",
                                                             "publishedAt": "2026-12-04T00:00:00Z"}}]}
YT_V = {"items": [{"id": {"videoId": "v1"}, "snippet": {"title": "Exemplomarca sofre ataque hacker", "channelTitle": "Canal",
                                                         "publishedAt": "2026-12-06T00:00:00Z"}}]}
BRAVE = {"web": {"results": [{"title": "Exemplomarca (@exemplomarca.promo) • Instagram", "url": "https://www.instagram.com/exemplomarca.promo/",
                              "description": "Promoção"},
                             {"title": "Post", "url": "https://www.instagram.com/p/abc/", "description": "Exemplomarca sorteio"}]}}
CRT = [{"name_value": "exemplomarca-login.com\nwww.exemplomarca-login.com", "not_before": "2026-12-05T00:00:00", "issuer_name": "C=US, O=Let's Encrypt"},
       {"name_value": "exemplomarca.com.br", "not_before": "2026-12-01T00:00:00", "issuer_name": "CA"},
       {"name_value": "velho-exemplomarca.net", "not_before": "2020-01-01T00:00:00", "issuer_name": "CA"},
       {"name_value": "nada.com", "not_before": "2026-12-05T00:00:00", "issuer_name": "CA"}]


class Resp:
    def __init__(self, body, status=200):
        self.body, self.status_code = json.dumps(body).encode(), status
    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(response=self)
    def iter_content(self, n):
        yield self.body


class Session:
    def __init__(self, fail=()):
        self.urls, self.headers, self.fail = [], [], fail
    def get(self, url, headers=None, **kw):
        self.urls.append(url); self.headers.append(headers or {})
        if any(f in url for f in self.fail):
            return Resp({}, 429)
        if "bsky.app" in url: return Resp(BSKY)
        if "mastodon.social" in url: return Resp(MASTO)
        if "reddit.com/search.json" in url: return Resp(REDDIT_POSTS)
        if "reddit.com/subreddits" in url: return Resp(REDDIT_SUBS)
        if "reddit.com/users" in url: return Resp(REDDIT_USERS)
        if "api.github.com" in url: return Resp(GH)
        if "youtube" in url: return Resp(YT_CH if "type=channel" in url else YT_V)
        if "search.brave.com" in url: return Resp(BRAVE if "instagram" in url else {"web": {"results": []}})
        if "crt.sh" in url: return Resp(CRT)
        if "certspotter" in url: return Resp([])  # Cert Spotter: sem certificados novos neste teste
        if any(h in url for h in ("ransomware.live", "haveibeenpwned", "pastebin", "t.me/s/")):
            return Resp([])  # fontes de vazamento: sem resultados neste teste
        raise AssertionError(url)


class _Fixed(news.datetime):
    @classmethod
    def now(cls, tz=None):
        return news.datetime(2026, 12, 7, 12, 0, tzinfo=tz)


def online(monkeypatch, keys=False):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    monkeypatch.setattr(social, "datetime", _Fixed)
    monkeypatch.setattr(news, "datetime", _Fixed)
    if keys:
        monkeypatch.setattr(social, "_key", lambda name: "k-123" if name else "")


def test_disabled_by_default():
    with pytest.raises(PermissionError):
        social.collect("Exemplomarca", session=Session())


def test_keyed_sources_report_missing_key(monkeypatch):
    online(monkeypatch)
    r = social.collect("Exemplomarca", 7, session=Session())
    assert r["sources"]["youtube"]["status"] == "not_configured" and "YOUTUBE_API_KEY" in r["sources"]["youtube"]["error"]
    assert r["sources"]["web_social"]["status"] == "not_configured"
    assert r["sources"]["bluesky"]["status"] == "ok" and r["baseline"] is True


def test_profiles_impersonation_and_official(monkeypatch):
    online(monkeypatch, keys=True)
    social.add_official("Exemplomarca", "https://bsky.app/profile/exemplomarca.bsky.social")
    social.add_official("Exemplomarca", "exemplomarca.com.br")
    r = social.collect("Exemplomarca", 7, session=Session())
    prof = {p["handle"]: p for p in r["profiles"]}
    assert prof["@exemplomarca.bsky.social"]["official"] and prof["@exemplomarca.bsky.social"]["severity"] == "informativo"
    fake = prof["@exemplomarca-suporte.bsky.social"]
    assert fake["impersonation"] and fake["recent"] and fake["severity"] == "alto" and "possível imitação" in fake["flags"]
    assert "@fulano.bsky.social" not in prof, "perfil que não usa nem cita o nome deve ser descartado"
    assert prof["@exemplomarca@mastodon.social"]["severity"] == "alto"
    assert prof["exemplomarca-dev"]["platform"] == "GitHub" and prof["exemplomarca-dev"]["severity"] == "médio"
    assert prof["exemplomarca.promo"]["platform"] == "Instagram"
    assert prof["Exemplomarca Brasil"]["platform"] == "YouTube" and prof["Exemplomarca Brasil"]["recent"]
    assert r["summary"]["impersonation"] >= 4 and r["summary"]["official"] == 2


def test_new_sites_from_certificates(monkeypatch):
    online(monkeypatch)
    social.add_official("Exemplomarca", "exemplomarca.com.br")
    r = social.collect("Exemplomarca", 7, sources=["crtsh"], session=Session())
    sites = {s["handle"]: s for s in r["sites"]}
    assert set(sites) == {"exemplomarca-login.com", "www.exemplomarca-login.com", "exemplomarca.com.br"}
    bad = sites["exemplomarca-login.com"]
    assert bad["severity"] == "alto" and any(f.startswith("palavras de phishing") for f in bad["flags"])
    assert sites["exemplomarca.com.br"]["official"] and sites["exemplomarca.com.br"]["severity"] == "informativo"
    assert "velho-exemplomarca.net" not in sites and "nada.com" not in sites


def test_posts_classified(monkeypatch):
    online(monkeypatch, keys=True)
    r = social.collect("Exemplomarca", 7, sources=["reddit", "youtube"], session=Session())
    titles = {p["name"]: p for p in r["posts"]}
    assert titles["Golpe usando o nome da Exemplomarca no Pix"]["severity"] == "médio"
    assert titles["Exemplomarca sofre ataque hacker"]["severity"] == "alto"
    assert "Outra coisa" not in titles
    assert any(p["handle"] == "r/exemplomarca" for p in r["profiles"])


def test_new_after_baseline_and_history(monkeypatch):
    online(monkeypatch)
    first = social.collect("Exemplomarca", 7, sources=["bluesky"], session=Session())
    assert first["baseline"] and first["summary"]["new"] == 0
    global BSKY
    BSKY["actors"].append({"handle": "exemplomarca-pix.bsky.social", "displayName": "Exemplomarca Pix"})
    try:
        second = social.collect("Exemplomarca", 7, sources=["bluesky"], session=Session())
    finally:
        BSKY["actors"].pop()
    assert not second["baseline"] and second["summary"]["new"] == 1
    newp = next(p for p in second["profiles"] if p["new"])
    assert newp["handle"] == "@exemplomarca-pix.bsky.social" and newp["severity"] == "alto" and "novo" in newp["flags"]
    assert len(social.history("Exemplomarca", "profile")) == 3


def test_mark_official_updates_history(monkeypatch):
    online(monkeypatch)
    social.collect("Exemplomarca", 7, sources=["bluesky"], session=Session())
    social.add_official("Exemplomarca", "@exemplomarca-suporte.bsky.social")
    h = {i["handle"]: i for i in social.history("Exemplomarca")}
    assert h["@exemplomarca-suporte.bsky.social"]["severity"] == "informativo" and h["@exemplomarca-suporte.bsky.social"]["official"]
    assert social.remove_official("Exemplomarca", "@exemplomarca-suporte.bsky.social") == {"removed": True}
    with pytest.raises(ValueError):
        social.add_official("Exemplomarca", "x")


def test_failure_isolated_and_keys_sent_in_header(monkeypatch):
    online(monkeypatch, keys=True)
    s = Session(fail=("reddit.com",))
    r = social.collect("Exemplomarca", 7, session=s)
    assert r["sources"]["reddit"] == {"status": "error", "count": 0, "error": "HTTP 429"}
    assert r["sources"]["bluesky"]["status"] == "ok"
    brave = [h for u, h in zip(s.urls, s.headers) if "brave" in u]
    assert brave and all(h.get("X-Subscription-Token") == "k-123" for h in brave)
    assert not any("k-123" in u for u in s.urls if "brave" in u)


def test_crtsh_short_name(monkeypatch):
    online(monkeypatch)
    r = social.collect("Acm", 7, sources=["crtsh"], session=Session())
    assert r["sources"]["crtsh"]["status"] == "error" and "curto" in r["sources"]["crtsh"]["error"]


def test_vault_accepts_new_keys():
    assert "YOUTUBE_API_KEY" in vault.ALLOWED_SECRETS and "BRAVE_SEARCH_API_KEY" in vault.ALLOWED_SECRETS


def test_watchlist_includes_social(monkeypatch):
    online(monkeypatch)
    import tests.test_news as TN
    class Both:
        def get(self, url, **kw):
            if any(h in url for h in ("news.google", "bing.com", "gdeltproject", "sec.example")):
                return TN.Session().get(url)
            return Session().get(url, **kw)
    news.add_term("Exemplomarca")
    out = news.run_watchlist(session=Both())
    row = out["terms"][0]
    assert row["term"] == "Exemplomarca" and "perfis" in row and "sites" in row and row["imitacoes"] >= 1
