"""Monitoramento de marca em feeds de notícia (v1.4.0)."""
import json
import pytest
import requests
from cti import news

GOOGLE = b"""<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>x</title>
<item><title>Exemplomarca sofre ataque hacker e tem dados vazados - Exame</title><link>https://news.google.com/a1</link>
<pubDate>Sun, 06 Dec 2026 10:00:00 GMT</pubDate><description>&lt;a href="x"&gt;Exemplomarca&lt;/a&gt; confirma incidente</description>
<source url="https://exame.com">Exame</source></item>
<item><title>Exemplomarca anuncia nova linha de refrigeradores - Valor</title><link>https://news.google.com/a2</link>
<pubDate>Sat, 05 Dec 2026 09:00:00 GMT</pubDate><source url="https://valor.com">Valor</source></item>
<item><title>Noticia antiga sobre Exemplomarca</title><link>https://news.google.com/old</link>
<pubDate>Mon, 01 Jan 2024 09:00:00 GMT</pubDate></item>
<item><title>Outra empresa sem relacao</title><link>https://news.google.com/a3</link>
<pubDate>Sat, 05 Dec 2026 09:00:00 GMT</pubDate></item>
</channel></rss>"""
BING = b"""<?xml version="1.0"?><rss version="2.0"><channel>
<item><title>Exemplomarca sofre ataque hacker e tem dados vazados</title><link>https://bing.com/n1</link>
<pubDate>Sun, 06 Dec 2026 11:00:00 GMT</pubDate><description>Golpe usa nome da Exemplomarca em boleto falso</description></item>
<item><title>Golpistas usam site falso da Exemplomarca</title><link>javascript:alert(1)</link>
<pubDate>Sun, 06 Dec 2026 12:00:00 GMT</pubDate></item></channel></rss>"""
ATOM = b"""<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><entry><title>Phishing em nome da Exemplomarca</title>
<link rel="alternate" href="https://sec.example/p"/><updated>2026-12-06T08:00:00Z</updated><summary>campanha</summary></entry>
<entry><title>Ransomware atinge varejista</title><link href="https://sec.example/r"/><updated>2026-12-06T08:00:00Z</updated></entry></feed>"""
GDELT = {"articles": [{"url": "https://intl.example/m", "title": "Exemplomarca expands in Mexico", "seendate": "20261206T090000Z",
                       "domain": "intl.example", "language": "English", "sourcecountry": "Mexico"}]}


class Resp:
    def __init__(self, body, status=200):
        self.body, self.status_code = body, status
    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(response=self)
    def iter_content(self, n):
        yield self.body


class Session:
    def __init__(self, fail=()):
        self.urls, self.fail = [], fail
    def get(self, url, **kw):
        self.urls.append(url)
        if any(f in url for f in self.fail):
            return Resp(b"", 503)
        if "news.google" in url: return Resp(GOOGLE)
        if "bing.com" in url: return Resp(BING)
        if "gdeltproject" in url: return Resp(json.dumps(GDELT).encode())
        if "sec.example" in url: return Resp(ATOM)
        return Resp(b"", 404)  # demais fontes (redes sociais) indisponíveis neste teste


def online(monkeypatch):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    monkeypatch.setattr(news, "datetime", _Fixed)


class _Fixed(news.datetime):
    @classmethod
    def now(cls, tz=None):
        return news.datetime(2026, 12, 7, 12, 0, tzinfo=tz)


def test_disabled_by_default():
    with pytest.raises(PermissionError):
        news.collect("Exemplomarca", session=Session())


def test_term_validation():
    with pytest.raises(ValueError):
        news.validate_term("ab")
    with pytest.raises(ValueError):
        news.validate_term("x" * 121)
    assert news.validate_term("  Exemplomarca   SA ") == "Exemplomarca SA"


def test_classify_categories():
    r = news.classify("Empresa sofre ataque hacker e dados vazados")
    assert r["severity"] == "alto" and "vazamento" in r["categories"] and "ataque cibernetico" in r["categories"]
    assert news.classify("Golpistas usam site falso")["severity"] == "médio"
    assert news.classify("Empresa anuncia nova fábrica")["severity"] == "informativo"
    assert news.classify("processo seletivo aberto")["severity"] == "informativo"


def test_collect_dedupe_filter_and_classify(monkeypatch):
    online(monkeypatch)
    s = Session()
    r = news.collect("Exemplomarca", 7, session=s)
    titles = [a["title"] for a in r["articles"]]
    assert sum("ataque hacker" in t for t in titles) == 1, "mesma notícia no Google e Bing deve ser deduplicada"
    dup = next(a for a in r["articles"] if "ataque hacker" in a["title"])
    assert dup["severity"] == "alto" and dup.get("also_in")
    assert not any("antiga" in t for t in titles), "fora da janela de dias"
    assert not any("Outra empresa" in t for t in titles), "não cita o termo"
    assert any(a["source"] == "gdelt" and a["country"] == "Mexico" for a in r["articles"])
    fake = next(a for a in r["articles"] if "site falso" in a["title"])
    assert fake["link"] is None and fake["severity"] == "médio"
    g = next(a for a in r["articles"] if "nova linha" in a["title"])
    assert g["outlet"] == "Valor" and g["published"].startswith("2026-12-05")
    assert r["by_severity"]["alto"] >= 1 and r["total"] == len(r["articles"]) and r["new"] == r["total"]
    assert all(set(v) >= {"status", "count"} for v in r["sources"].values())
    assert json.dumps(r, ensure_ascii=False)


def test_new_only_once_and_history(monkeypatch):
    online(monkeypatch)
    news.add_term("Exemplomarca")
    first = news.collect("Exemplomarca", 7, session=Session())
    second = news.collect("Exemplomarca", 7, session=Session())
    assert first["new"] > 0 and second["new"] == 0
    assert not any(a["new"] for a in second["articles"])
    hist = news.history("Exemplomarca")
    assert len(hist) == first["total"] and all("first_seen" in h for h in hist)
    assert all(h["severity"] == "alto" for h in news.history("Exemplomarca", "alto"))
    t = news.list_terms()[0]
    assert t["term"] == "Exemplomarca" and t["articles"] == first["total"] and t["last_run"]


def test_source_failure_is_isolated(monkeypatch):
    online(monkeypatch)
    r = news.collect("Exemplomarca", 7, session=Session(fail=("bing.com",)))
    assert r["sources"]["bing_news"] == {"status": "error", "count": 0, "error": "HTTP 503"}
    assert r["sources"]["google_news"]["status"] == "ok" and r["total"] > 0


def test_custom_feeds_filtered_by_term(monkeypatch):
    online(monkeypatch)
    monkeypatch.setenv("CTI_NEWS_FEEDS", "https://sec.example/feed, http://inseguro.example/feed, lixo")
    assert news.custom_feeds() == ["https://sec.example/feed"]
    r = news.collect("Exemplomarca", 7, sources=["custom"], session=Session())
    assert [a["title"] for a in r["articles"]] == ["Phishing em nome da Exemplomarca"]
    assert r["articles"][0]["link"] == "https://sec.example/p" and r["articles"][0]["severity"] == "médio"


def test_rejects_xml_entities():
    evil = b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa">]><rss><channel><item><title>&a;</title></item></channel></rss>'
    with pytest.raises(ValueError):
        news.parse_feed(evil)


def test_size_limit(monkeypatch):
    online(monkeypatch)
    monkeypatch.setattr(news, "MAX_BYTES", 10)
    r = news.collect("Exemplomarca", 7, sources=["google_news"], session=Session())
    assert r["sources"]["google_news"]["status"] == "error" and r["total"] == 0


def test_invalid_source(monkeypatch):
    online(monkeypatch)
    with pytest.raises(ValueError):
        news.collect("Exemplomarca", 7, sources=["twitter"], session=Session())


def test_terms_crud():
    news.add_term("Exemplomarca", 30)
    news.add_term("Exemplomarca", 30)
    assert [t["term"] for t in news.list_terms()] == ["Exemplomarca"]
    assert news.remove_term("Exemplomarca", purge=True) == {"removed": True}
    assert news.list_terms() == []


def test_watchlist(monkeypatch):
    online(monkeypatch)
    news.add_term("Exemplomarca")
    monkeypatch.setattr(news, "requests", type("R", (), {"Session": Session, "RequestException": requests.RequestException}))
    out = news.run_watchlist(session=Session())
    assert out["terms"][0]["term"] == "Exemplomarca" and out["terms"][0]["total"] > 0


def test_feeds_from_dashboard(monkeypatch):
    online(monkeypatch)
    with pytest.raises(ValueError):
        news.add_feed("http://inseguro.example/feed")
    with pytest.raises(ValueError):
        news.add_feed("javascript:alert(1)")
    news.add_feed("https://sec.example/feed", "<b>Sec</b> Example")
    assert news.list_feeds()[0]["name"] == "Sec Example"
    monkeypatch.setenv("CTI_NEWS_FEEDS", "https://sec.example/feed,https://outro.example/rss")
    assert news.custom_feeds() == ["https://sec.example/feed", "https://outro.example/rss"]
    monkeypatch.setenv("CTI_NEWS_FEEDS", "")
    r = news.collect("Exemplomarca", 7, sources=["custom"], session=Session())
    assert [a["title"] for a in r["articles"]] == ["Phishing em nome da Exemplomarca"]
    assert news.remove_feed("https://sec.example/feed") == {"removed": True} and news.list_feeds() == []


def test_feed_check(monkeypatch):
    with pytest.raises(PermissionError):
        news.test_feed("https://sec.example/feed", session=Session())
    online(monkeypatch)
    ok = news.test_feed("https://sec.example/feed", session=Session())
    assert ok["ok"] and ok["items"] == 2 and ok["sample"][0].startswith("Phishing")
    bad = news.test_feed("https://bing.com/x", session=Session(fail=("bing.com",)))
    assert bad == {"ok": False, "error": "HTTP 503"}
