"""Fontes adicionais de inteligência (v1.9.0): abuse.ch ThreatFox, URLhaus e Feodo Tracker,
SANS DShield, CVE.org (registro oficial) e cve.now (CVE + KEV + EPSS + exploits em um só lugar).

ThreatFox e URLhaus usam a mesma chave Auth-Key da abuse.ch cadastrada para o MalwareBazaar.
Somente consultas de metadados; nada é enviado ou baixado.
"""
from __future__ import annotations

import threading
import time
from typing import Any
from urllib.parse import quote

from .base import Connector, ConnectorResult
from ..normalization import IOC

ABUSE_SECRET = "MALWAREBAZAAR_API_KEY"  # chave única da abuse.ch (auth.abuse.ch)
EMPTY = {"no_result", "no_results", "hash_not_found", "ioc_not_found", "illegal_search_term"}


def _t(v: Any, n: int = 300) -> Any:
    return v[:n] if isinstance(v, str) else v


def _https(v: Any) -> str | None:
    return v if isinstance(v, str) and v.startswith("https://") else None


class ThreatFox(Connector):
    """IOCs associados a famílias de malware (C2, payloads, botnets)."""
    name = "threatfox"; secret_name = ABUSE_SECRET
    supported = {"ipv4", "domain", "url", "md5", "sha1", "sha256"}
    URL = "https://threatfox-api.abuse.ch/api/v1/"

    def lookup(self, ioc: IOC) -> ConnectorResult:
        body = ({"query": "search_hash", "hash": ioc.value} if ioc.type in {"md5", "sha1", "sha256"}
                else {"query": "search_ioc", "search_term": ioc.value, "exact_match": True})
        data = self.request("POST", self.URL, headers={"Auth-Key": self.api_key, "Accept": "application/json"}, json=body)
        status = data.get("query_status") if isinstance(data, dict) else None
        if status in EMPTY:
            return ConnectorResult(self.name, "ok", {"found": False, "iocs": []}, note="IOC não encontrado no ThreatFox")
        if status != "ok":
            raise ValueError(f"ThreatFox respondeu {status or 'formato inesperado'}")
        rows = [{"ioc": _t(r.get("ioc"), 200), "threat_type": _t(r.get("threat_type_desc") or r.get("threat_type"), 120),
                 "malware": _t(r.get("malware_printable") or r.get("malware"), 120),
                 "confidence": r.get("confidence_level"), "first_seen": r.get("first_seen"), "last_seen": r.get("last_seen"),
                 "tags": [_t(t, 60) for t in (r.get("tags") or [])[:15]], "reporter": _t(r.get("reporter"), 60),
                 "link": f"https://threatfox.abuse.ch/ioc/{r['id']}/" if str(r.get("id", "")).isdigit() else None}
                for r in (data.get("data") or [])[:25] if isinstance(r, dict)]
        return ConnectorResult(self.name, "ok", {"found": bool(rows), "iocs": rows})


class URLhaus(Connector):
    """URLs e hosts que distribuem malware; para hashes, as URLs que entregaram o arquivo."""
    name = "urlhaus"; secret_name = ABUSE_SECRET
    supported = {"ipv4", "domain", "url", "md5", "sha256"}
    BASE = "https://urlhaus-api.abuse.ch/v1/"

    def lookup(self, ioc: IOC) -> ConnectorResult:
        h = {"Auth-Key": self.api_key, "Accept": "application/json"}
        if ioc.type == "url":
            path, form = "url/", {"url": ioc.value}
        elif ioc.type in {"md5", "sha256"}:
            path, form = "payload/", {f"{ioc.type}_hash": ioc.value}
        else:
            path, form = "host/", {"host": ioc.value}
        data = self.request("POST", self.BASE + path, headers=h, data=form)
        status = data.get("query_status") if isinstance(data, dict) else None
        if status in EMPTY:
            return ConnectorResult(self.name, "ok", {"found": False}, note="Não encontrado no URLhaus")
        if status != "ok":
            raise ValueError(f"URLhaus respondeu {status or 'formato inesperado'}")
        urls = data.get("urls") or []
        out = {"found": True, "kind": path.strip("/"),
               "threat": _t(data.get("threat"), 80), "url_status": data.get("url_status"),
               "signature": _t(data.get("signature"), 120), "file_type": _t(data.get("file_type"), 40),
               "first_seen": data.get("firstseen") or data.get("date_added") or data.get("first_seen"),
               "url_count": int(data.get("url_count") or len(urls) or 0),
               "online": sum(1 for u in urls if isinstance(u, dict) and u.get("url_status") == "online")
                         + (1 if data.get("url_status") == "online" else 0),
               "tags": [_t(t, 60) for t in (data.get("tags") or [])[:15]] if isinstance(data.get("tags"), list) else [],
               "blacklists": {k: v for k, v in (data.get("blacklists") or {}).items() if isinstance(v, str)},
               "urls": [{"url": _t(u.get("url"), 300), "status": u.get("url_status"), "threat": _t(u.get("threat"), 60),
                         "date_added": u.get("date_added") or u.get("firstseen")}
                        for u in urls[:20] if isinstance(u, dict)],
               "link": _https(data.get("urlhaus_reference"))}
        return ConnectorResult(self.name, "ok", out, note="URLs exibidas sempre desarmadas no painel")


_feodo_cache: dict[str, Any] = {"at": 0.0, "rows": {}}
_feodo_lock = threading.Lock()


class FeodoTracker(Connector):
    """Servidores de comando e controle (C2) de botnets. Lista pública, sem chave, em cache por 30 minutos."""
    name = "feodo_tracker"; secret_name = None; supported = {"ipv4"}
    URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
    TTL = 1800

    def _table(self) -> dict[str, dict]:
        with _feodo_lock:
            if time.time() - _feodo_cache["at"] < self.TTL and _feodo_cache["rows"]:
                return _feodo_cache["rows"]
        data = self.request("GET", self.URL)
        rows = {}
        for r in data if isinstance(data, list) else []:
            if isinstance(r, dict) and r.get("ip_address"):
                rows[str(r["ip_address"])] = {"port": r.get("port"), "status": r.get("status"), "malware": _t(r.get("malware"), 60),
                                              "as_name": _t(r.get("as_name"), 120), "country": r.get("country"),
                                              "first_seen": r.get("first_seen"), "last_online": r.get("last_online")}
        with _feodo_lock:
            _feodo_cache.update(at=time.time(), rows=rows)
        return rows

    def lookup(self, ioc: IOC) -> ConnectorResult:
        hit = self._table().get(ioc.value)
        return ConnectorResult(self.name, "ok", {"found": bool(hit), **(hit or {})},
                               note=None if hit else "IP fora da lista de C2 do Feodo Tracker")


class DShield(Connector):
    """SANS Internet Storm Center: quantas vezes o IP atacou sensores pelo mundo."""
    name = "dshield"; secret_name = None; supported = {"ipv4"}

    def lookup(self, ioc: IOC) -> ConnectorResult:
        data = self.request("GET", f"https://isc.sans.edu/api/ip/{quote(ioc.value)}?json",
                            headers={"User-Agent": "CTI local (uso interno de seguranca)"})
        ip = data.get("ip") if isinstance(data, dict) else None
        ip = ip if isinstance(ip, dict) else {}
        num = lambda v: int(v) if str(v or "").isdigit() else 0
        feeds = ip.get("threatfeeds") if isinstance(ip.get("threatfeeds"), dict) else {}
        out = {"count": num(ip.get("count")), "attacks": num(ip.get("attacks")), "mindate": ip.get("mindate"),
               "maxdate": ip.get("maxdate"), "as_name": _t(ip.get("asname"), 120), "country": ip.get("ascountry"),
               "threatfeeds": sorted(feeds)[:20]}
        return ConnectorResult(self.name, "ok", out)


class CVEOrg(Connector):
    """Registro oficial da CVE (CVE Program / MITRE)."""
    name = "cve_org"; secret_name = None; supported = {"cve"}

    def lookup(self, ioc: IOC) -> ConnectorResult:
        data = self.request("GET", f"https://cveawg.mitre.org/api/cve/{quote(ioc.value)}")
        meta = data.get("cveMetadata") or {}
        cna = (data.get("containers") or {}).get("cna") or {}
        desc = next((d.get("value") for d in cna.get("descriptions") or [] if str(d.get("lang", "")).startswith("en")), "")
        affected = [f"{a.get('vendor', '?')} {a.get('product', '?')}" for a in (cna.get("affected") or [])[:10]]
        cvss = None
        for m in cna.get("metrics") or []:
            for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
                if isinstance(m.get(k), dict) and m[k].get("baseScore") is not None:
                    cvss = cvss or {"score": m[k]["baseScore"], "severity": m[k].get("baseSeverity")}
        out = {"state": meta.get("state"), "assigner": meta.get("assignerShortName"), "published": meta.get("datePublished"),
               "updated": meta.get("dateUpdated"), "title": _t(cna.get("title"), 200), "description": _t(desc, 600),
               "affected": affected, "cvss": cvss,
               "problem_types": [_t(d.get("description"), 120) for p in cna.get("problemTypes") or []
                                 for d in p.get("descriptions") or []][:5],
               "link": f"https://www.cve.org/CVERecord?id={ioc.value}"}
        return ConnectorResult(self.name, "ok", out)


def _find(d: Any, *keys: str) -> Any:
    """Procura a primeira chave existente (em qualquer nível raso) — formato do cve.now pode variar."""
    if not isinstance(d, dict):
        return None
    for k in keys:
        if d.get(k) not in (None, ""):
            return d[k]
    for v in d.values():
        if isinstance(v, dict):
            for k in keys:
                if v.get(k) not in (None, ""):
                    return v[k]
    return None


class CveNow(Connector):
    """cve.now: uma entrada por CVE juntando CVE List, NVD, GitHub, OSV, CISA KEV, EPSS e Exploit-DB."""
    name = "cve_now"; secret_name = None; supported = {"cve"}

    def lookup(self, ioc: IOC) -> ConnectorResult:
        data = self.request("GET", f"https://cve.now/api/v1/entries/{quote(ioc.value)}", allow_redirects=True)
        kev = _find(data, "kev", "inKev", "in_kev", "isKev")
        epss = _find(data, "epss", "epssScore", "epss_score")
        if isinstance(epss, dict):
            epss = epss.get("score") or epss.get("epss")
        exploit = _find(data, "exploited", "publicExploit", "public_exploit", "exploits", "hasExploit")
        out = {"title": _t(_find(data, "title", "name"), 200), "kev": bool(kev) if kev is not None else None,
               "epss": float(epss) if isinstance(epss, (int, float, str)) and str(epss).replace(".", "", 1).isdigit() else None,
               "exploit": bool(exploit) if exploit is not None else None,
               "severity": _t(_find(data, "severity", "cvssSeverity"), 20),
               "fixed": _find(data, "fixedVersions", "fixed_versions", "fix"),
               "link": f"https://cve.now/{ioc.value}"}
        return ConnectorResult(self.name, "ok", out)
