"""MalwareBazaar: detalhes do get_info e feeds (v1.3.0)."""
import pytest
import requests
from cti.integrations import malwarebazaar as mb
from cti.integrations.connectors import MalwareBazaar
from cti.normalization import normalize

H = "b" * 64


class Session:
    def __init__(self, payload, status=200):
        self.payload, self.status, self.calls = payload, status, []
    def request(self, *args, **kwargs):
        self.calls.append((args, kwargs)); s = self
        class R:
            status_code = s.status
            def raise_for_status(self):
                if s.status >= 400: raise requests.HTTPError(response=self)
            def json(self): return s.payload
        return R()


RICH = {"query_status": "ok", "data": [{
    "sha256_hash": H, "md5_hash": "c" * 32, "sha1_hash": "d" * 40, "ssdeep": "3:abc", "tlsh": "T1ABC",
    "imphash": "e" * 32, "file_name": "invoice.exe", "file_type": "exe", "signature": "AgentTesla",
    "tags": ["AgentTesla", "exe"], "first_seen": "2026-11-30 10:00:00", "reporter": "abuse_ch", "origin_country": "DE",
    "archive_pw": "infected", "comment": "x" * 900,
    "intelligence": {"clamav": ["Win.Trojan.Agent"], "downloads": "120", "uploads": "3"},
    "vendor_intel": {"ANY.RUN": [{"verdict": "Malicious activity", "malware_family": "agenttesla",
                                  "analysis_url": "https://app.any.run/tasks/1"}],
                     "Triage": {"malware_family": "agenttesla", "score": "10", "link": "javascript:alert(1)"},
                     "ReversingLabs": {"threat_name": "Win32.Trojan.Agent", "status": "MALICIOUS"},
                     "Empty": {"nothing": True}},
    "yara_rules": [{"rule_name": "AgentTesla_Strings", "author": "x", "description": "d", "reference": "r"}],
    "comments": [{"date_added": "2026-12-01", "display_name": "analyst", "comment": "c2 em smtp"}],
    "file_information": [{"context": "dropped_by_url", "value": "http://evil.example/x"}],
    "code_sign": [{"subject_cn": "Fake Corp", "issuer_cn": "CA", "serial_number": "01"}]}]}


def test_get_info_rich_fields(monkeypatch):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    r = MalwareBazaar(session=Session(RICH), override_key="k" * 10).safe_lookup(normalize(H))
    s = r["data"]["samples"][0]
    assert "archive_pw" not in s and len(s["comment"]) == 500
    assert {v["vendor"] for v in s["vendor_intel"]} == {"ANY.RUN", "Triage", "ReversingLabs"}
    triage = next(v for v in s["vendor_intel"] if v["vendor"] == "Triage")
    assert triage["link"] is None and triage["score"] == "10"
    assert s["yara_rules"][0]["rule_name"] == "AgentTesla_Strings" and "reference" not in s["yara_rules"][0]
    assert s["intelligence"]["clamav"] == ["Win.Trojan.Agent"] and s["ssdeep"] == "3:abc"
    assert s["comments"][0]["author"] == "analyst" and s["code_sign"][0]["subject_cn"] == "Fake Corp"
    assert s["file_information"][0]["value"] == "http://evil.example/x"


def test_feed_requires_external_lookups():
    with pytest.raises(PermissionError):
        mb.recent(session=Session({}), key="k" * 10)


def test_feed_requires_key(monkeypatch):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    with pytest.raises(LookupError):
        mb.recent(session=Session({}))


def test_recent(monkeypatch):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    s = Session({"query_status": "ok", "data": [{"sha256_hash": H, "signature": "Emotet", "file_type": "xls",
                                                 "archive_pw": "infected"}]})
    out = mb.recent("100", session=s, key="k" * 10)
    assert s.calls[0][1]["data"] == {"query": "get_recent", "selector": "100"}
    assert out["count"] == 1 and out["samples"][0]["link"].endswith(H + "/") and "archive_pw" not in out["samples"][0]


def test_recent_bad_selector(monkeypatch):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    with pytest.raises(ValueError):
        mb.recent("all", session=Session({}), key="k" * 10)


@pytest.mark.parametrize("kind,query,field", [("tag", "get_taginfo", "tag"), ("signature", "get_siginfo", "signature"),
                                              ("file_type", "get_file_type", "file_type")])
def test_search_mapping(kind, query, field, monkeypatch):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    s = Session({"query_status": "ok", "data": []})
    mb.search(kind, "AgentTesla", 5000, session=s, key="k" * 10)
    assert s.calls[0][1]["data"] == {"query": query, field: "AgentTesla", "limit": 1000}


def test_search_not_found(monkeypatch):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    out = mb.search("tag", "nada", session=Session({"query_status": "tag_not_found"}), key="k" * 10)
    assert out["count"] == 0 and out["samples"] == []


def test_search_rejects_bad_value(monkeypatch):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    with pytest.raises(ValueError):
        mb.search("tag", "x;rm -rf /", session=Session({}), key="k" * 10)


def test_search_bad_status(monkeypatch):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    with pytest.raises(ValueError):
        mb.search("tag", "Emotet", session=Session({"query_status": "wrong_auth_key"}), key="k" * 10)
