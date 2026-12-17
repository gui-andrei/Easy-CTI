"""Vazamentos, ransomware, Telegram, paste e vulnerabilidades das tecnologias (v1.6.0)."""
import json
import pytest
import requests
from cti import underground as ug, social, news

RW = [{"victim": "Exemplomarca S.A.", "group": "akira", "attackdate": "2026-12-03 10:00:00", "country": "BR",
       "domain": "exemplomarca.com.br", "activity": "Manufacturing", "description": "Dados de RH",
       "claim_url": "http://abcdefghijklmnop.onion/x", "url": "https://www.ransomware.live/id/abc"},
      {"victim": "Outra Empresa", "group": "lockbit3", "attackdate": "2026-12-03", "domain": "outra.com"}]
TG = """<html><div class="tgme_widget_message text_not_supported_wrap js-widget_message" data-post="leaks_br/101">
<div class="tgme_widget_message_text js-message_text" dir="auto">Vendendo acesso VPN da <b>Exemplomarca</b><br/>dados vazados de clientes</div>
<time datetime="2026-12-05T08:00:00+00:00" class="time">08:00</time></div>
<div class="tgme_widget_message js-widget_message" data-post="leaks_br/102">
<div class="tgme_widget_message_text js-message_text" dir="auto">nada a ver</div>
<time datetime="2026-12-05T09:00:00+00:00"></time></div></html>"""
PASTES = [{"key": "Ab12Cd34", "title": "dump", "date": "1796428800"}, {"key": "Zz99Yy88", "title": "x", "date": "1796428800"},
          {"key": "../evil", "title": "bad"}]
GH = {"items": [{"path": "config/.env", "html_url": "https://github.com/u/r/blob/main/config/.env",
                 "repository": {"full_name": "u/r"}, "text_matches": [{"fragment": "SMTP_PASSWORD=x\\nuser@exemplomarca.com.br"}]}]}
HIBP = [{"Name": "ExemplomarcaLeak", "Title": "Exemplomarca", "Domain": "exemplomarca.com.br", "BreachDate": "2026-11-01",
         "AddedDate": "2026-12-02T00:00:00Z", "PwnCount": 12000, "DataClasses": ["Email addresses", "Passwords"]},
        {"Name": "Other", "Title": "Other", "Domain": "other.com", "BreachDate": "2020-01-01", "AddedDate": "2020-01-01T00:00:00Z"}]
NVD = {"vulnerabilities": [
    {"cve": {"id": "CVE-2026-1111", "published": "2026-12-01T00:00:00.000", "descriptions": [{"lang": "en", "value": "FortiOS RCE"}],
             "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}},
    {"cve": {"id": "CVE-2026-2222", "published": "2026-12-02T00:00:00.000", "descriptions": [{"lang": "en", "value": "minor"}],
             "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 4.3, "baseSeverity": "MEDIUM"}}]}}}]}
KEV = {"vulnerabilities": [{"cveID": "CVE-2026-1111", "vendorProject": "Fortinet", "product": "FortiGate", "dateAdded": "2026-12-03",
                            "knownRansomwareCampaignUse": "Known", "shortDescription": "x"},
                           {"cveID": "CVE-2026-3333", "vendorProject": "Fortinet", "product": "FortiGate", "dateAdded": "2026-12-04",
                            "shortDescription": "older cve, newly exploited"}]}
EPSS = {"data": [{"cve": "CVE-2026-1111", "epss": "0.91"}, {"cve": "CVE-2026-2222", "epss": "0.01"}]}


class Resp:
    def __init__(self, body, status=200):
        self.body = body if isinstance(body, bytes) else (body.encode() if isinstance(body, str) else json.dumps(body).encode())
        self.status_code = status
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
        if any(f in url for f in self.fail): return Resp({}, 503)
        if "ransomware.live" in url: return Resp(RW)
        if "t.me/s/" in url: return Resp(TG)
        if "api_scraping.php" in url: return Resp(PASTES)
        if "api_scrape_item.php?i=Ab12Cd34" in url: return Resp("login: admin@exemplomarca.com.br\npassword: Verao2026!")
        if "api_scrape_item.php" in url: return Resp("sem relacao")
        if "api.github.com" in url: return Resp(GH)
        if "haveibeenpwned" in url: return Resp(HIBP if "domain=" not in url else HIBP[:1])
        if "nvd.nist.gov" in url: return Resp(NVD)
        if "cisa.gov" in url: return Resp(KEV)
        if "api.first.org" in url: return Resp(EPSS)
        raise AssertionError(url)


class _Fixed(news.datetime):
    @classmethod
    def now(cls, tz=None):
        return news.datetime(2026, 12, 7, 12, 0, tzinfo=tz)


def online(monkeypatch, keys=False, pastebin=False):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    monkeypatch.setenv("CTI_PASTEBIN_SCRAPING", "true" if pastebin else "false")
    for m in (ug, social, news):
        monkeypatch.setattr(m, "datetime", _Fixed)
    if keys:
        monkeypatch.setattr(social, "_key", lambda name: "tok-1" if name else "")


def test_disabled_by_default():
    with pytest.raises(PermissionError):
        ug.collect("Exemplomarca", session=Session())
    with pytest.raises(PermissionError):
        ug.vulns(session=Session())


def test_ransomware_victim_without_onion(monkeypatch):
    online(monkeypatch)
    r = ug.collect("Exemplomarca", 30, sources=["ransomware"], session=Session())
    assert r["summary"]["ransomware"] == 1
    it = r["items"][0]
    assert it["severity"] == "alto" and it["group"] == "akira" and it["link"] == "https://www.ransomware.live/id/abc"
    assert ".onion" not in json.dumps(r)


def test_telegram_channels(monkeypatch):
    online(monkeypatch)
    r = ug.collect("Exemplomarca", 30, sources=["telegram"], session=Session())
    assert r["sources"]["telegram"]["status"] == "not_configured"
    with pytest.raises(ValueError):
        ug.add_channel("ab")
    assert ug.add_channel("https://t.me/s/leaks_br")["name"] == "leaks_br"
    r = ug.collect("Exemplomarca", 30, sources=["telegram"], session=Session())
    assert len(r["items"]) == 1
    m = r["items"][0]
    assert m["link"] == "https://t.me/leaks_br/101" and m["severity"] == "alto" and "Exemplomarca" in m["text"]


def test_pastebin_requires_opt_in_and_flags_credentials(monkeypatch):
    online(monkeypatch)
    r = ug.collect("Exemplomarca", 30, sources=["pastebin"], session=Session())
    assert r["sources"]["pastebin"]["status"] == "not_configured"
    online(monkeypatch, pastebin=True)
    s = Session()
    r = ug.collect("Exemplomarca", 30, sources=["pastebin"], session=s)
    assert len(r["items"]) == 1 and r["items"][0]["credentials"] and r["items"][0]["severity"] == "alto"
    assert not any("evil" in u for u in s.urls)


def test_github_needs_token_and_uses_header(monkeypatch):
    online(monkeypatch)
    assert ug.collect("Exemplomarca", 30, sources=["github"], session=Session())["sources"]["github"]["status"] == "not_configured"
    online(monkeypatch, keys=True)
    s = Session()
    r = ug.collect("Exemplomarca", 30, sources=["github"], session=s)
    assert r["items"][0]["credentials"] and r["items"][0]["severity"] == "alto"
    assert all("tok-1" not in u for u in s.urls) and any(h.get("Authorization") == "Bearer tok-1" for h in s.headers)


def test_breaches_with_official_domain(monkeypatch):
    online(monkeypatch)
    social.add_official("Exemplomarca", "exemplomarca.com.br")
    r = ug.collect("Exemplomarca", 30, sources=["breaches"], session=Session())
    assert r["official_domains"] == ["exemplomarca.com.br"]
    b = {i["title"]: i for i in r["items"]}
    assert "Vazamento Exemplomarca" in b and b["Vazamento Exemplomarca"]["severity"] == "alto"
    assert "Vazamento Other" not in b


def test_new_after_baseline_and_failure_isolated(monkeypatch):
    online(monkeypatch)
    first = ug.collect("Exemplomarca", 30, sources=["ransomware", "breaches"], session=Session())
    assert first["baseline"] and first["summary"]["new"] == 0
    RW.append({"victim": "Exemplomarca Filial", "group": "qilin", "attackdate": "2026-12-06", "domain": ""})
    from cti import ransomware_live
    ransomware_live.reset_limits()  # v2.3.0: a API v2 aceita 1 req/min por endpoint; o teste simula o minuto seguinte
    try:
        second = ug.collect("Exemplomarca", 30, sources=["ransomware", "breaches"], session=Session(fail=("haveibeenpwned",)))
    finally:
        RW.pop()
    assert second["summary"]["new"] == 1 and second["sources"]["breaches"]["status"] == "error"
    assert len(ug.history("Exemplomarca")) == 3


def test_vulns_kev_epss(monkeypatch):
    online(monkeypatch)
    with pytest.raises(ValueError):
        ug.vulns(session=Session())
    ug.add_tech("Fortinet FortiGate")
    r = ug.vulns(30, session=Session())
    rows = {c["cve"]: c for c in r["cves"]}
    assert rows["CVE-2026-1111"]["kev"] and rows["CVE-2026-1111"]["ransomware"] and rows["CVE-2026-1111"]["severity"] == "alto"
    assert rows["CVE-2026-1111"]["epss"] == 0.91 and rows["CVE-2026-1111"]["cvss"] == 9.8
    assert rows["CVE-2026-2222"]["severity"] == "baixo"
    assert "CVE-2026-3333" in rows and rows["CVE-2026-3333"]["kev"], "CVE antiga que entrou no KEV na janela"
    assert r["cves"][0]["cve"] == "CVE-2026-1111" and r["summary"]["kev"] == 2


def test_lists_validation():
    with pytest.raises(ValueError):
        ug.add_tech("x")
    ug.add_tech("SAP NetWeaver")
    assert [t["name"] for t in ug.list_tech()] == ["SAP NetWeaver"]
    assert ug.remove("tech_watch", "SAP NetWeaver") == {"removed": True}
    with pytest.raises(ValueError):
        ug.remove("users; drop", "x")


def test_github_key_allowed():
    from cti import vault
    assert "GITHUB_TOKEN" in vault.ALLOWED_SECRETS
