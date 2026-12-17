import pytest
from cti.normalization import normalize
from cti.integrations.connectors import VirusTotal, AbuseIPDB, OTX, URLScan, HybridAnalysis, ShodanInternetDB, NVD

class Response:
    status_code=200
    def raise_for_status(self): pass
    def json(self): return {"ok":True}
class Session:
    def __init__(self): self.calls=[]
    def request(self,*args,**kwargs): self.calls.append((args,kwargs)); return Response()

@pytest.mark.parametrize("cls,value,part", [
(VirusTotal,"example.com","/domains/example.com"),(AbuseIPDB,"8.8.8.8","/check"),
(OTX,"example.com","/domain/example.com/general"),(URLScan,"example.com","/search/"),
(HybridAnalysis,"44d88612fea8a8f36de82e1278abb02f","/search/hash"),(ShodanInternetDB,"8.8.8.8","internetdb.shodan.io"),(NVD,"CVE-2024-3094","/cves/2.0")])
def test_connector_endpoint(cls,value,part,monkeypatch):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS","true")
    s=Session(); c=cls(session=s, override_key="secret-value")
    result=c.safe_lookup(normalize(value))
    assert result["status"]=="ok" and part in s.calls[0][0][1]

def test_disabled_by_default():
    result=VirusTotal(override_key="x").safe_lookup(normalize("example.com"))
    assert result["status"]=="disabled"

def test_type_not_applicable(monkeypatch):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS","true")
    assert AbuseIPDB(override_key="x").safe_lookup(normalize("example.com"))["status"]=="not_applicable"


class JSONSession:
    def __init__(self, payload, status=200):
        self.payload, self.status, self.calls = payload, status, []
    def request(self, *args, **kwargs):
        self.calls.append((args, kwargs)); s = self
        class R:
            status_code = s.status
            def raise_for_status(self):
                if s.status >= 400:
                    import requests
                    raise requests.HTTPError(response=self)
            def json(self): return s.payload
        return R()


SAMPLE = "a" * 64


def test_malwarebazaar_found(monkeypatch):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    from cti.integrations.connectors import MalwareBazaar
    payload = {"query_status": "ok", "data": [{"sha256_hash": SAMPLE, "signature": "AgentTesla", "file_type": "exe",
                                               "tags": ["AgentTesla"], "first_seen": "2026-11-30 10:00:00", "unwanted": "x"}]}
    s = JSONSession(payload)
    r = MalwareBazaar(session=s, override_key="secret-value").safe_lookup(normalize(SAMPLE))
    args, kwargs = s.calls[0]
    assert args[0] == "POST" and "mb-api.abuse.ch" in args[1]
    assert kwargs["data"] == {"query": "get_info", "hash": SAMPLE} and kwargs["headers"]["Auth-Key"] == "secret-value"
    assert r["status"] == "ok" and r["data"]["found"] and r["data"]["samples"][0]["signature"] == "AgentTesla"
    assert "unwanted" not in r["data"]["samples"][0] and r["data"]["samples"][0]["link"].endswith(SAMPLE + "/")


def test_malwarebazaar_not_found(monkeypatch):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    from cti.integrations.connectors import MalwareBazaar
    r = MalwareBazaar(session=JSONSession({"query_status": "hash_not_found"}), override_key="k" * 10).safe_lookup(normalize(SAMPLE))
    assert r["status"] == "ok" and r["data"]["found"] is False


def test_malwarebazaar_bad_key_is_error(monkeypatch):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    from cti.integrations.connectors import MalwareBazaar
    r = MalwareBazaar(session=JSONSession({"query_status": "no_api_key"}), override_key="k" * 10).safe_lookup(normalize(SAMPLE))
    assert r["status"] == "error" and "no_api_key" in r["error"]


def test_malwarebazaar_only_hashes(monkeypatch):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    from cti.integrations.connectors import MalwareBazaar
    assert MalwareBazaar(override_key="k" * 10).safe_lookup(normalize("example.com"))["status"] == "not_applicable"


def test_hybrid_falls_back_to_post(monkeypatch):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    class S(JSONSession):
        def request(self, method, url, **kw):
            self.status = 405 if method == "GET" else 200
            return super().request(method, url, **kw)
    s = S([{"verdict": "malicious", "threat_score": 100}])
    r = HybridAnalysis(session=s, override_key="k" * 10).safe_lookup(normalize(SAMPLE))
    assert r["status"] == "ok" and [c[0][0] for c in s.calls] == ["GET", "POST"]
