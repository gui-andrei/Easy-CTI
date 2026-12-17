"""Serviços externos SIMULADOS da etapa 3 (sem rede): servidor TAXII 2.1, feeds RSS/CSV/JSON, CrowdStrike Falcon (OAuth2,
IOC Management, Alerts) e Wazuh (API do manager e indexador). Contrato escrito a partir da documentação pública conhecida —
**não é validação real**; confira os caminhos com a versão instalada/tenant. Dados fictícios (example.com, faixas de
documentação RFC 5737)."""
from __future__ import annotations

import base64
import json
from urllib.parse import parse_qs, urlsplit

MEDIA = "application/taxii+json;version=2.1"
GREEN = "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb"
RED = "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1"
TS = "2026-12-10T10:00:00.000Z"
IDENT = "identity--0f6b1f8e-1111-4c3b-9a2a-0c0de0000001"
MAL = "malware--0f6b1f8e-2222-4c3b-9a2a-0c0de0000002"
IND_IP = "indicator--0f6b1f8e-3333-4c3b-9a2a-0c0de0000003"
IND_HASH = "indicator--0f6b1f8e-4444-4c3b-9a2a-0c0de0000004"
IND_RED = "indicator--0f6b1f8e-5555-4c3b-9a2a-0c0de0000005"
REL = "relationship--0f6b1f8e-6666-4c3b-9a2a-0c0de0000006"
HASH = "4d7a1c9e" * 8
TAXII_OBJECTS = [
    {"type": "identity", "spec_version": "2.1", "id": IDENT, "created": TS, "modified": TS, "name": "Produtor Exemplo de Inteligência",
     "identity_class": "organization", "object_marking_refs": [GREEN], "date_added": "2026-12-10T10:00:01.000Z"},
    {"type": "malware", "spec_version": "2.1", "id": MAL, "created": TS, "modified": TS, "name": "Malware Exemplo Feed", "is_family": True,
     "confidence": 90, "object_marking_refs": [GREEN], "created_by_ref": IDENT, "x_cti_inferred": True, "date_added": "2026-12-10T10:00:02.000Z"},
    {"type": "indicator", "spec_version": "2.1", "id": IND_IP, "created": TS, "modified": TS, "name": "C2 do Malware Exemplo",
     "pattern": "[ipv4-addr:value = '203.0.113.77']", "pattern_type": "stix", "valid_from": TS, "indicator_types": ["malicious-activity"],
     "confidence": 80, "object_marking_refs": [GREEN], "date_added": "2026-12-10T10:00:03.000Z"},
    {"type": "marking-definition", "spec_version": "2.1", "id": GREEN, "created": "2022-10-01T00:00:00.000Z", "name": "TLP:GREEN",
     "extensions": {}, "date_added": "2026-12-10T10:00:04.000Z"},
    {"type": "indicator", "spec_version": "2.1", "id": IND_HASH, "created": TS, "modified": TS, "name": "Carga do Malware Exemplo",
     "pattern": f"[file:hashes.'SHA-256' = '{HASH}']", "pattern_type": "stix", "valid_from": TS, "confidence": 85,
     "object_marking_refs": [GREEN], "date_added": "2026-12-10T10:00:05.000Z"},
    {"type": "location", "spec_version": "2.1", "id": "location--0f6b1f8e-7777-4c3b-9a2a-0c0de0000007", "created": TS, "modified": TS,
     "country": "BR", "date_added": "2026-12-10T10:00:06.000Z"},
    {"type": "relationship", "spec_version": "2.1", "id": REL, "created": TS, "modified": TS, "relationship_type": "indicates",
     "source_ref": IND_IP, "target_ref": MAL, "confidence": 80, "object_marking_refs": [GREEN], "date_added": "2026-12-10T10:00:07.000Z"},
    {"type": "indicator", "spec_version": "2.1", "id": IND_RED, "created": TS, "modified": TS, "name": "Indicador restrito (RED)",
     "pattern": "[domain-name:value = 'restrito.exemplo-falso.net']", "pattern_type": "stix", "valid_from": TS, "confidence": 70,
     "object_marking_refs": [RED], "date_added": "2026-12-10T10:00:08.000Z"},
]
RSS = b"""<?xml version="1.0"?><rss version="2.0"><channel><title>Blog Exemplo</title>
<item><title>Campanha de phishing contra exemplo-marca</title><link>https://blog.example.com/campanha-1</link>
<description>Infraestrutura em 198.51.100.23 e painel-falso.exemplo-falso.net</description><pubDate>Mon, 14 Dec 2026 10:00:00 GMT</pubDate></item>
<item><title>Relatorio semanal</title><link>https://blog.example.com/semana-50</link><description>Sem IOCs.</description></item>
</channel></rss>"""
CSV = (b"# feed de exemplo\nindicador,tipo,confianca,visto_em\n198.51.100.31,ip,70,2026-12-12T08:00:00Z\n"
       b"dominio-ruim.exemplo-falso.net,domain,90,2026-12-12\nhttps://exemplo-falso.net/login,url,55,\n"
       b"nao-e-ioc,domain,50,\n" + ("7f3a9c2d" * 8).encode() + b",hash,80,2026-12-11\n")
JSONF = json.dumps({"data": {"items": [{"ioc": "198.51.100.41", "kind": "ip", "score": 75, "first": "2026-12-13T00:00:00Z"},
                                       {"ioc": "phish@exemplo-falso.net", "kind": "email", "score": 60},
                                       {"ioc": "CVE-2021-41773", "kind": "auto", "score": 60}]}}).encode()
ALERTS = [{"composite_id": "cid:ind:alerta-1", "created_timestamp": "2026-12-15T22:10:00Z", "device": {"hostname": "estacao-07"},
           "sha256": HASH, "severity_name": "High", "tactic": "Execution", "technique": "User Execution"},
          {"composite_id": "cid:ind:alerta-2", "created_timestamp": "2026-12-15T23:00:00Z", "device": {"hostname": "servidor-app-02"},
           "ioc_type": "ipv4", "ioc_value": "203.0.113.77", "severity_name": "Medium"},
          {"composite_id": "cid:ind:alerta-3", "created_timestamp": "2026-12-15T23:30:00Z", "device": {"hostname": "estacao-09"},
           "sha256": "e1b2" * 16, "severity_name": "Low"}]
WAZUH_HITS = [{"_id": "w-1", "_source": {"timestamp": "2026-12-15T21:00:00.000+0000", "agent": {"name": "srv-web-01", "id": "003"},
                                         "rule": {"id": "31103", "level": 6, "description": "Acesso web de origem suspeita"},
                                         "data": {"srcip": "198.51.100.31"}}},
              {"_id": "w-2", "_source": {"timestamp": "2026-12-15T21:30:00.000+0000", "agent": {"name": "srv-arq-02", "id": "007"},
                                         "rule": {"id": "554", "level": 7, "description": "Arquivo adicionado ao sistema"},
                                         "syscheck": {"sha256_after": HASH}}}]
HOSTS = {"taxii.example.com": "192.0.2.10", "feeds.example.com": "192.0.2.11", "blog.example.com": "192.0.2.12",
         "wazuh-manager.example.com": "192.0.2.20", "wazuh-indexer.example.com": "192.0.2.21", "outro-cti.example.com": "192.0.2.30",
         "interno.example.com": "10.0.0.8", "meta.example.com": "169.254.169.254"}


def resolve(host: str) -> list[str]:
    return [HOSTS[host]] if host in HOSTS else (["192.0.2.99"] if host.endswith("example.com") else [])


class Resp:
    def __init__(self, status=200, body=b"", ctype="application/json", headers=None):
        self.status_code = status
        self.content = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.headers = {"Content-Type": ctype, **(headers or {})}

    def iter_content(self, n):
        for i in range(0, len(self.content), n):
            yield self.content[i:i + n]


class Fake:
    def __init__(self):
        self.reset()

    def reset(self):
        self.log: list[dict] = []
        self.falcon_iocs: dict[str, dict] = {}
        self.falcon_throttle = 0
        self.falcon_token_n = 0
        self.wazuh_lists: dict[str, str] = {}
        self.wazuh_restarts = 0
        self.taxii_require = "leitor-feed:senha-feed-exemplo"
        self.redirect = False
        self.big = False

    # requests.Session
    def request(self, method, url, headers=None, params=None, data=None, json=None, auth=None, verify=True, timeout=None,
                allow_redirects=True, stream=False):
        u = urlsplit(url)
        q = {k: v[-1] for k, v in parse_qs(u.query).items()}
        q.update({k: (v if isinstance(v, str) else str(v)) for k, v in (params or {}).items()})
        h = {k.lower(): v for k, v in (headers or {}).items()}
        self.log.append({"method": method, "host": u.hostname, "path": u.path, "params": q, "headers": h, "json": json,
                         "data": data if isinstance(data, (bytes, str)) else data, "auth": bool(auth), "verify": verify})
        if self.redirect:
            return Resp(302, b"", headers={"Location": "https://169.254.169.254/"})
        if u.hostname == "taxii.example.com" or u.hostname == "outro-cti.example.com":
            return self._taxii(u.path, q, h)
        if u.hostname == "feeds.example.com" or u.hostname == "blog.example.com":
            if self.big:
                return Resp(200, b"x" * (11 * 1024 * 1024), "text/plain")
            body = {"/rss.xml": (RSS, "application/rss+xml"), "/iocs.csv": (CSV, "text/csv"), "/iocs.json": (JSONF, "application/json")}.get(u.path)
            return Resp(200, body[0], body[1]) if body else Resp(404, {"erro": "nao encontrado"})
        if u.hostname.endswith("crowdstrike.com"):
            return self._falcon(method, u.path, q, h, data, json)
        if u.hostname == "wazuh-manager.example.com":
            return self._wazuh(method, u.path, q, h, data, auth)
        if u.hostname == "wazuh-indexer.example.com":
            if not auth:
                return Resp(401, {"error": "unauthorized"})
            if not u.path.startswith("/wazuh-alerts-"):
                return Resp(403, {"error": "forbidden"})
            return Resp(200, {"hits": {"total": {"value": len(WAZUH_HITS)}, "hits": WAZUH_HITS}})
        return Resp(404, {"erro": "host simulado desconhecido"})

    # ------------------------------------------------------------------ TAXII
    def _taxii(self, path, q, h):
        if "application/taxii+json" not in h.get("accept", ""):
            return Resp(406, {"title": "Not Acceptable"}, MEDIA)
        auth = h.get("authorization", "")
        if not auth.startswith("Basic ") or base64.b64decode(auth[6:]).decode() != self.taxii_require:
            return Resp(401, {"title": "Unauthorized"}, MEDIA)
        if path == "/taxii2/":
            return Resp(200, {"title": "TAXII Exemplo", "default": "https://taxii.example.com/api1/",
                              "api_roots": ["https://taxii.example.com/api1/", "https://outra-origem.example.net/api9/"]}, MEDIA)
        if path == "/api1/":
            return Resp(200, {"title": "Raiz 1", "versions": [MEDIA], "max_content_length": 10485760}, MEDIA)
        if path == "/api1/collections/":
            return Resp(200, {"collections": [{"id": "col-exemplo-1", "title": "Indicadores Exemplo", "can_read": True, "can_write": False,
                                               "media_types": ["application/stix+json;version=2.1"]}]}, MEDIA)
        if path == "/api1/collections/col-exemplo-1/objects/":
            objs = [o for o in TAXII_OBJECTS if not q.get("added_after") or o["date_added"] > q["added_after"]]
            start = int(q.get("next") or 0)
            limit = min(int(q.get("limit") or 3), 3)
            page = objs[start:start + limit]
            more = start + limit < len(objs)
            env = {"more": more, "objects": page}
            if more:
                env["next"] = str(start + limit)
            hdr = {"X-TAXII-Date-Added-First": page[0]["date_added"], "X-TAXII-Date-Added-Last": page[-1]["date_added"]} if page else {}
            return Resp(200, env, MEDIA, hdr)
        return Resp(404, {"title": "Not Found"}, MEDIA)

    # ------------------------------------------------------------------ Falcon
    def _falcon(self, method, path, q, h, data, body):
        if path == "/oauth2/token":
            d = data or {}
            if d.get("client_id") != "id-falcon-exemplo" or d.get("client_secret") != "segredo-falcon-exemplo-123":
                return Resp(401, {"errors": [{"code": 401, "message": "access denied, invalid client"}]})
            self.falcon_token_n += 1
            return Resp(201, {"access_token": f"tok-falcon-{self.falcon_token_n}", "expires_in": 1799, "token_type": "bearer"})
        if not h.get("authorization", "").startswith("Bearer tok-falcon-"):
            return Resp(401, {"errors": [{"code": 401, "message": "access denied, authorization failed"}]})
        if self.falcon_throttle:
            self.falcon_throttle -= 1
            return Resp(429, {"errors": [{"code": 429, "message": "API rate limit exceeded"}]}, headers={"X-RateLimit-RetryAfter": "0"})
        if path == "/iocs/queries/indicators/v1":
            f = q.get("filter", "")
            ids = [k for k, v in self.falcon_iocs.items() if f"value:'{v['value']}'" in f] if f else list(self.falcon_iocs)
            return Resp(200, {"meta": {"pagination": {"total": len(self.falcon_iocs)}}, "resources": ids[:int(q.get("limit") or 100)], "errors": []})
        if path == "/iocs/entities/indicators/v1":
            if method == "POST":
                res = []
                for ind in (body or {}).get("indicators", []):
                    if ind["action"] == "prevent" and ind["type"] not in ("md5", "sha256"):
                        res.append({"type": ind["type"], "value": ind["value"], "message_type": "error", "message": "prevent not allowed"})
                        continue
                    rid = f"falcon-ioc-{len(self.falcon_iocs) + 1}"
                    self.falcon_iocs[rid] = dict(ind, id=rid)
                    res.append({**ind, "id": rid})
                return Resp(201, {"resources": res, "errors": []})
            if method == "PATCH":
                for ind in (body or {}).get("indicators", []):
                    if ind["id"] in self.falcon_iocs:
                        self.falcon_iocs[ind["id"]].update({k: v for k, v in ind.items() if v})
                return Resp(200, {"resources": [], "errors": []})
            if method == "DELETE":
                self.falcon_iocs.pop(q.get("ids"), None)
                return Resp(200, {"resources": [q.get("ids")], "errors": []})
        if path == "/alerts/queries/alerts/v2":
            return Resp(200, {"resources": [a["composite_id"] for a in ALERTS], "errors": []})
        if path == "/alerts/entities/alerts/v2":
            ids = set((body or {}).get("composite_ids") or [])
            return Resp(200, {"resources": [a for a in ALERTS if a["composite_id"] in ids], "errors": []})
        return Resp(404, {"errors": [{"code": 404, "message": "not found"}]})

    # ------------------------------------------------------------------ Wazuh
    def _wazuh(self, method, path, q, h, data, auth):
        if path == "/security/user/authenticate":
            return Resp(200, {"data": {"token": "jwt-wazuh-exemplo"}, "error": 0}) if auth else Resp(401, {"title": "Unauthorized"})
        if h.get("authorization") != "Bearer jwt-wazuh-exemplo":
            return Resp(401, {"title": "Unauthorized", "error": 1})
        if path == "/manager/info":
            return Resp(200, {"data": {"affected_items": [{"version": "v4.9.0"}]}, "error": 0})
        if path.startswith("/lists/files/") and method == "PUT":
            self.wazuh_lists[path.rsplit("/", 1)[1]] = data.decode() if isinstance(data, bytes) else str(data)
            return Resp(200, {"data": {"affected_items": [path]}, "message": "CDB list file uploaded", "error": 0})
        if path == "/manager/restart" and method == "PUT":
            self.wazuh_restarts += 1
            return Resp(200, {"message": "Restart request sent", "error": 0})
        return Resp(404, {"title": "Not Found", "error": 1})


FAKE = Fake()


def install(monkeypatch=None):
    from cti import egress, falcon, wazuh
    FAKE.reset()
    falcon.reset_tokens()
    wazuh.reset_tokens()
    pairs = ((egress, "SESSION_FACTORY", lambda: FAKE), (egress, "RESOLVER", resolve), (falcon, "_sleep", lambda s: None))
    for mod, name, val in pairs:
        if monkeypatch is not None:
            monkeypatch.setattr(mod, name, val)
        else:
            setattr(mod, name, val)
    return FAKE
