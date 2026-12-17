"""Fontes da v1.9.0: ThreatFox, URLhaus, Feodo, DShield, CVE.org, cve.now, Cert Spotter, alertas e internet."""
import json
import pytest
import requests
from cti.integrations import extra, CONNECTORS
from cti.integrations.extra import ThreatFox, URLhaus, FeodoTracker, DShield, CVEOrg, CveNow
from cti.normalization import normalize
from cti.risk import assess
from cti import alerts, social, news

H = "a" * 64


class R:
    def __init__(self, body, status=200):
        self.body = body if isinstance(body, bytes) else (body.encode() if isinstance(body, str) else json.dumps(body).encode())
        self.status_code = status
    def raise_for_status(self):
        if self.status_code >= 400: raise requests.HTTPError(response=self)
    def json(self): return json.loads(self.body)
    def iter_content(self, n): yield self.body


TF = {"query_status": "ok", "data": [{"id": "123", "ioc": "1.2.3.4:443", "threat_type": "botnet_cc", "threat_type_desc": "C2",
                                     "malware_printable": "Cobalt Strike", "confidence_level": 100, "tags": ["cs"], "first_seen": "2026-12-01"}]}
UH_HOST = {"query_status": "ok", "url_count": 3, "urls": [{"url": "http://evil.example/a.exe", "url_status": "online", "threat": "malware_download"},
                                                          {"url": "http://evil.example/b", "url_status": "offline"}],
           "blacklists": {"spamhaus_dbl": "abused_legit_malware"}, "urlhaus_reference": "https://urlhaus.abuse.ch/host/evil.example/"}
UH_PAY = {"query_status": "ok", "signature": "AgentTesla", "file_type": "exe", "url_count": 2, "urls": [{"url": "http://x/y", "url_status": "offline"}]}
FEODO = [{"ip_address": "5.6.7.8", "port": 443, "status": "online", "malware": "QakBot", "country": "US"}]
DSH = {"ip": {"number": "9.9.9.9", "count": "120", "attacks": "40", "maxdate": "2026-12-06", "asname": "AS-X", "threatfeeds": {"blocklistde": {}}}}
CVEORG = {"cveMetadata": {"state": "PUBLISHED", "assignerShortName": "fortinet", "datePublished": "2026-12-01"},
          "containers": {"cna": {"title": "FortiOS RCE", "descriptions": [{"lang": "en", "value": "RCE"}],
                                 "affected": [{"vendor": "Fortinet", "product": "FortiOS"}],
                                 "metrics": [{"cvssV3_1": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}}
CVENOW = {"id": "CVE-2026-1111", "title": "FortiOS RCE", "kev": True, "epss": 0.91, "exploited": True, "severity": "critical"}


class Sess:
    def __init__(self): self.calls = []
    def request(self, method, url, **kw):
        self.calls.append((method, url, kw))
        if "threatfox" in url: return R(TF if "1.2.3.4" in json.dumps(kw.get("json")) else {"query_status": "no_result"})
        if "urlhaus" in url: return R(UH_PAY if "payload" in url else UH_HOST)
        if "feodotracker" in url: return R(FEODO)
        if "isc.sans.edu" in url: return R(DSH)
        if "cveawg" in url: return R(CVEORG)
        if "cve.now" in url: return R(CVENOW)
        raise AssertionError(url)


def online(mp):
    mp.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    extra._feodo_cache.update(at=0.0, rows={})


def test_registered_connectors():
    names = [c.name for c in CONNECTORS]
    assert len(names) == 15 and {"threatfox", "urlhaus", "feodo_tracker", "dshield", "cve_org", "cve_now", "shodan_api"} <= set(names)


def test_abuse_ch_needs_key(monkeypatch):
    online(monkeypatch)
    assert ThreatFox(Sess()).safe_lookup(normalize("1.2.3.4"))["status"] == "not_configured"
    assert URLhaus(Sess()).safe_lookup(normalize("evil.example"))["status"] == "not_configured"


def test_threatfox_and_urlhaus(monkeypatch):
    online(monkeypatch)
    s = Sess()
    tf = ThreatFox(s, override_key="k").safe_lookup(normalize("1.2.3.4"))
    assert tf["data"]["found"] and tf["data"]["iocs"][0]["malware"] == "Cobalt Strike" and tf["data"]["iocs"][0]["link"].endswith("/123/")
    assert s.calls[0][2]["headers"]["Auth-Key"] == "k"
    assert ThreatFox(Sess(), override_key="k").safe_lookup(normalize("8.8.8.8"))["data"]["found"] is False
    uh = URLhaus(Sess(), override_key="k").safe_lookup(normalize("evil[.]example"))
    assert uh["data"]["found"] and uh["data"]["online"] == 1 and uh["data"]["kind"] == "host"
    pay = URLhaus(Sess(), override_key="k").safe_lookup(normalize(H))
    assert pay["data"]["kind"] == "payload" and pay["data"]["signature"] == "AgentTesla"


def test_feodo_cache_dshield_cve(monkeypatch):
    online(monkeypatch)
    s = Sess()
    assert FeodoTracker(s).safe_lookup(normalize("5.6.7.8"))["data"]["malware"] == "QakBot"
    assert FeodoTracker(s).safe_lookup(normalize("1.1.1.1"))["data"]["found"] is False
    assert sum("feodotracker" in c[1] for c in s.calls) == 1, "lista deve vir do cache na 2ª consulta"
    d = DShield(Sess()).safe_lookup(normalize("9.9.9.9"))["data"]
    assert d["count"] == 120 and d["attacks"] == 40 and d["threatfeeds"] == ["blocklistde"]
    c = CVEOrg(Sess()).safe_lookup(normalize("CVE-2026-1111"))["data"]
    assert c["cvss"]["score"] == 9.8 and c["affected"] == ["Fortinet FortiOS"]
    n = CveNow(Sess()).safe_lookup(normalize("CVE-2026-1111"))["data"]
    assert n["kev"] is True and n["epss"] == 0.91 and n["exploit"] is True


def test_risk_uses_new_sources():
    ev = {"threatfox": {"data": {"found": True, "iocs": [{"malware": "Cobalt Strike"}]}},
          "feodo_tracker": {"data": {"found": True, "malware": "QakBot", "status": "online"}}}
    r = assess(ev)
    assert r["score"] == 100 and any("Feodo" in x for x in r["reasons"]) and any("ThreatFox" in x for x in r["reasons"])
    r2 = assess({"urlhaus": {"data": {"found": True, "kind": "host", "online": 2, "url_count": 5}}, "dshield": {"data": {"count": 10, "attacks": 50}}})
    assert r2["verdict"] == "médio" and any("online" in x for x in r2["reasons"])
    assert assess({"cve_now": {"data": {"kev": True, "epss": 0.5}}})["score"] == 55


RSS = b"""<?xml version="1.0"?><rss version="2.0"><channel><item><title>Critical Vulnerability in Fortinet FortiGate CVE-2026-1111</title>
<link>https://cert.europa.eu/x</link><pubDate>Mon, 07 Dec 2026 10:00:00 GMT</pubDate><description>exploited</description></item></channel></rss>"""
CTIR = b"""<html><a href="/gsi/pt-br/assuntos/ctir/alertas/2026/alerta-112">ALERTA 112/2026 Vulnerabilidade cr\xc3\xadtica no Microsoft Office</a>
<a href="/menu">Menu</a><a href="javascript:x()">ALERTA 999/2026 malicioso</a></html>"""
JFEED = {"items": [{"id": "CVE-2026-2", "title": "CVE-2026-2 SAP NetWeaver RCE", "url": "https://cve.now/CVE-2026-2", "date_published": "2026-12-06T00:00:00Z"}]}


class FeedSess:
    def get(self, url, **kw):
        if "cert.europa.eu" in url: return R(RSS)
        if "gov.br/gsi" in url: return R(CTIR)
        if "cve.now" in url: return R(json.dumps(JFEED))
        if "ioda" in url: return R({"data": [{"from": 1796500000, "until": 1796503600, "location": {"name": "Brasil"}, "datasource": "bgp", "score": 80}]})
        if "certspotter" in url: return R([{"id": "99", "dns_names": ["vpn.exemplomarca.com.br"], "not_before": "2026-12-05T00:00:00Z",
                                            "issuer": {"friendly_name": "Let's Encrypt"}}])
        return R(b"", 503)


def test_alerts_feeds_and_tech_match(monkeypatch):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    from cti import underground
    underground.add_tech("Fortinet FortiGate")
    r = alerts.fetch_alerts(session=FeedSess())
    st = r["sources"]
    assert st["certeu"]["status"] == "ok" and st["ctir"]["status"] == "ok" and st["cvenow"]["status"] == "ok"
    assert st["certbr"]["status"] == "error"
    titles = [i["title"] for i in r["items"]]
    assert any(t.startswith("ALERTA 112/2026") for t in titles) and not any("999" in t for t in titles) and "Menu" not in titles
    eu = next(i for i in r["items"] if i["source"] == "certeu")
    assert eu["severity"] == "alto" and eu["cves"] == ["CVE-2026-1111"] and eu["technologies"] == ["Fortinet FortiGate"]
    assert r["summary"]["com_tecnologia"] == 1


def test_alert_url_override(monkeypatch):
    monkeypatch.setenv("CTI_ALERT_URL_CERTBR", "https://exemplo.br/rss.xml")
    assert alerts.source_url("certbr") == "https://exemplo.br/rss.xml"
    assert "/alertas/20" in alerts.source_url("ctir")


def test_internet_context(monkeypatch):
    with pytest.raises(PermissionError):
        alerts.internet_context(session=FeedSess())
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    with pytest.raises(ValueError):
        alerts.internet_context("Brasil", session=FeedSess())
    r = alerts.internet_context("br", 7, session=FeedSess())
    assert r["sources"]["ioda"]["status"] == "ok" and r["events"][0]["duration_min"] == 60
    assert r["sources"]["cloudflare"]["status"] == "not_configured"


def test_certspotter_official_domains(monkeypatch):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    monkeypatch.setattr(social, "datetime", type("F", (news.datetime,), {"now": classmethod(lambda c, tz=None: news.datetime(2026, 12, 7, tzinfo=tz))}))
    r = social.collect("Exemplomarca", 7, sources=["certspotter"], session=FeedSess())
    assert r["sources"]["certspotter"]["status"] == "not_configured"
    social.add_official("Exemplomarca", "exemplomarca.com.br")
    r = social.collect("Exemplomarca", 7, sources=["certspotter"], session=FeedSess())
    site = r["sites"][0]
    assert site["handle"] == "vpn.exemplomarca.com.br" and site["severity"] == "baixo" and "certificado novo" in site["flags"][0]
