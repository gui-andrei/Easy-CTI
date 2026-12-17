"""Achados de varredura ativa AUTORIZADA (v2.3.0): SpiderFoot ativo + nuclei → fila "Corrigir primeiro".

Fluxo "Varrer domínio autorizado": descoberta passiva + varredura ativa do SpiderFoot (portas, serviços,
banners) → nuclei nos serviços http(s) e hosts descobertos → processamento:

* normalização de TCP_PORT_OPEN, TCP_PORT_OPEN_BANNER, WEBSERVER_BANNER, WEBSERVER_TECHNOLOGY, SOFTWARE_USED,
  OPERATING_SYSTEM, SSL_CERTIFICATE_* e VULNERABILITY_CVE_* em achados por ativo/porta;
* produto/versão extraídos dos banners (regex) → CVEs **candidatas** (NVD por CPE) — "candidata — validar no ativo";
* resultados do nuclei → evidência "confirmado por nuclei (template X)";
* enriquecimento com CISA KEV (prazo, ação exigida, uso por ransomware) e EPSS;
* fila de prioridade, deduplicação, histórico novo → persistente → corrigido, diferença entre varreduras,
  plano de correção (CSV/Markdown) e objetos STIX no grafo de conhecimento.

Nada é corrigido, bloqueado ou enviado automaticamente.
"""
from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import os
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote, urlsplit

import requests

from . import __version__, nuclei, pdtools, shodan_api, spiderfoot as sf
from .config import settings

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SEV_ORDER = {"crítico": 0, "alto": 1, "médio": 2, "baixo": 3, "informativo": 4}
# v2.4.0: exploit público (metadados do Shodan Exploits) entra entre KEV e EPSS alto.
PRIORITY_LABELS = {1: "KEV + uso por ransomware", 2: "KEV (explorada ativamente)", 3: "exploit público + EPSS alto", 4: "EPSS alto",
                   5: "CVSS crítico/alto", 6: "serviço exposto de risco", 7: "demais achados"}
PRIORITY_ORDER_TEXT = ("KEV com uso por ransomware → KEV → exploit público + EPSS alto → EPSS alto → CVSS crítico/alto → "
                       "serviço exposto de risco → demais")
SCHEMA = """
CREATE TABLE IF NOT EXISTS active_findings (
 id TEXT PRIMARY KEY, target TEXT NOT NULL, asset TEXT NOT NULL, ip TEXT, port INTEGER, service TEXT, product TEXT,
 version TEXT, kind TEXT NOT NULL, cve TEXT, title TEXT NOT NULL, evidence TEXT NOT NULL, template_id TEXT, matched_at TEXT,
 cvss REAL, epss REAL, epss_percentile REAL, kev INTEGER NOT NULL DEFAULT 0, kev_due TEXT, kev_action TEXT,
 ransomware INTEGER NOT NULL DEFAULT 0, priority INTEGER NOT NULL, severity TEXT NOT NULL, recommendation TEXT NOT NULL,
 status TEXT NOT NULL, validated INTEGER NOT NULL DEFAULT 0, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
 first_run TEXT NOT NULL, last_run TEXT NOT NULL, corrected_run TEXT, data_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS active_findings_target ON active_findings(target, status);
CREATE TABLE IF NOT EXISTS active_runs (
 run_id TEXT PRIMARY KEY, target TEXT NOT NULL, started_at TEXT NOT NULL, finished_at TEXT, status TEXT NOT NULL,
 stage TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', sf_scan_id TEXT, used_spiderfoot INTEGER NOT NULL DEFAULT 0,
 used_nuclei INTEGER NOT NULL DEFAULT 0, actor TEXT, authorization_ref TEXT, counts_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS active_run_findings (run_id TEXT NOT NULL, finding_id TEXT NOT NULL, PRIMARY KEY(run_id, finding_id));
CREATE TABLE IF NOT EXISTS active_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS active_cache (key TEXT PRIMARY KEY, at REAL NOT NULL, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS active_assets (
 target TEXT NOT NULL, host TEXT NOT NULL, in_scope INTEGER NOT NULL, ips_json TEXT NOT NULL DEFAULT '[]',
 cnames_json TEXT NOT NULL DEFAULT '[]', takeover TEXT, ports_json TEXT NOT NULL DEFAULT '[]', http_json TEXT NOT NULL DEFAULT '[]',
 sources_json TEXT NOT NULL DEFAULT '[]', first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, last_run TEXT NOT NULL,
 PRIMARY KEY(target, host)
);
"""
EVIDENCE_LABELS = {"nuclei": None, "banner": "candidata — validar no ativo", "spiderfoot": "SpiderFoot — validar no ativo",
                   "naabu": "observado na varredura ativa (naabu)", "httpx": "observado na sondagem web (httpx)",
                   "dnsx": "candidato — validar (DNS)", "shodan": "indexado pelo Shodan — validar no ativo",
                   "tlsx": "observado na conexão TLS (tlsx)"}
SHODAN_CROSS = {"both": "confirmado: indexado pelo Shodan e observado na varredura ativa",
                "only": "visto pelo Shodan mas não confirmado na varredura ativa",
                "unchecked": "indexado pelo Shodan — validar no ativo (sem varredura ativa nesta execução)",
                "port": "porta observada na varredura ativa; produto/versão indexados pelo Shodan — validar no ativo",
                "vuln_nuclei": "confirmado por nuclei; também indexada pelo Shodan",
                "vuln_banner": "indexada pelo Shodan e inferida do banner na varredura ativa — validar no ativo"}


def evidence_label(f: dict[str, Any]) -> str:
    if f.get("evidence") == "nuclei":
        return f"confirmado por nuclei (template {f.get('template_id')})"
    if f.get("evidence") == "shodan" and f.get("shodan_crosscheck"):
        return f["shodan_crosscheck"]
    return EVIDENCE_LABELS.get(f.get("evidence"), "validar no ativo") or ""

# ----------------------------------------------------------------------------- serviços e produtos
PORT_SERVICES = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 111: "rpcbind",
                 135: "msrpc", 139: "netbios", 143: "imap", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
                 587: "submission", 636: "ldaps", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle",
                 2049: "nfs", 2375: "docker", 3306: "mysql", 3389: "rdp", 5432: "postgresql", 5601: "kibana",
                 5900: "vnc", 5985: "winrm", 5986: "winrm", 6379: "redis", 8006: "proxmox", 8080: "http-alt",
                 8443: "https-alt", 9090: "admin-web", 9200: "elasticsearch", 10000: "webmin", 11211: "memcached",
                 27017: "mongodb"}
CRITICAL_EXPOSED = {23, 135, 139, 445, 1433, 1521, 2375, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 9200, 11211, 27017}
ADMIN_PANELS = {5601, 8006, 9090, 10000}
HTTP_PORTS = {80: "http", 443: "https", 8080: "http", 8443: "https", 8000: "http", 8888: "http", 9443: "https"}
EXPOSURE_ADVICE = {
    "rdp": "Remover o RDP da internet; acesso somente via VPN/ZTNA com MFA e bloqueio na borda.",
    "smb": "Bloquear SMB (139/445) na borda; nunca expor compartilhamentos à internet.",
    "netbios": "Bloquear NetBIOS/SMB na borda.", "msrpc": "Bloquear MSRPC (135) na borda.",
    "telnet": "Desativar o Telnet (texto claro); usar SSH com chave e restrição de origem.",
    "vnc": "Remover o VNC da internet; usar VPN e autenticação forte.",
    "winrm": "Restringir o WinRM à rede de gestão; não expor à internet.",
    "docker": "API do Docker exposta permite controle total do host: fechar imediatamente e exigir TLS mútuo.",
    "redis": "Não expor o Redis; exigir autenticação e restringir por firewall.",
    "elasticsearch": "Não expor o Elasticsearch; habilitar autenticação e restringir por firewall.",
    "memcached": "Não expor o memcached (risco de vazamento e amplificação).",
    "mongodb": "Não expor o MongoDB; habilitar autenticação e restringir por firewall.",
}
DB_SERVICES = {"mssql", "mysql", "postgresql", "oracle"}
BANNER_PRODUCTS = [  # (produto, regex da versão, CPE fornecedor:produto para o NVD — candidata)
    ("Apache HTTP Server", r"Apache(?:/| httpd )(\d+\.\d+\.\d+)", "apache:http_server"),
    ("nginx", r"nginx/(\d+\.\d+\.\d+)", "f5:nginx"),
    ("OpenResty", r"openresty/(\d+\.\d+\.\d+(?:\.\d+)?)", "openresty:openresty"),
    ("OpenSSH", r"OpenSSH[_ ](\d+\.\d+(?:p\d+)?)", "openbsd:openssh"),
    ("Dropbear SSH", r"dropbear_(\d+\.\d+)", "dropbear_ssh_project:dropbear_ssh"),
    ("Microsoft IIS", r"Microsoft-IIS/(\d+\.\d+)", "microsoft:internet_information_services"),
    ("Exim", r"Exim (\d+\.\d+(?:\.\d+)?)", "exim:exim"),
    ("vsftpd", r"vsFTPd (\d+\.\d+\.\d+)", "vsftpd_project:vsftpd"),
    ("ProFTPD", r"ProFTPD (\d+\.\d+\.\d+[a-z]?)", "proftpd:proftpd"),
    ("OpenSSL", r"OpenSSL/(\d+\.\d+\.\d+[a-z]?)", "openssl:openssl"),
    ("PHP", r"PHP/(\d+\.\d+\.\d+)", "php:php"),
    ("Apache Tomcat", r"Tomcat/(\d+\.\d+\.\d+)", "apache:tomcat"),
    ("Eclipse Jetty", r"Jetty\(?/?(\d+\.\d+\.\d+)", "eclipse:jetty"),
    ("lighttpd", r"lighttpd/(\d+\.\d+\.\d+)", "lighttpd:lighttpd"),
    ("Squid", r"squid/(\d+\.\d+(?:\.\d+)?)", "squid-cache:squid"),
    ("MySQL", r"MySQL(?: Community Server)?[ /](\d+\.\d+\.\d+)", "oracle:mysql"),
    ("MariaDB", r"(\d+\.\d+\.\d+)-MariaDB", "mariadb:mariadb"),
    ("Microsoft HTTPAPI", r"Microsoft-HTTPAPI/(\d+\.\d+)", None),
]
# versões sem suporte (fim de vida) — regra simples e documentada; "desatualizada" eleva para alto
EOL_BELOW = {"PHP": (8, 1), "OpenSSH": (8, 0), "Microsoft IIS": (8, 5), "OpenSSL": (1, 1), "nginx": (1, 20),
             "Apache HTTP Server": (2, 4), "Apache Tomcat": (9, 0), "MySQL": (8, 0)}
HOOKS: dict[str, Callable[..., Any]] = {}  # testes: "kev", "epss", "nvd" (respostas simuladas)


def _run(fn):
    from .storage import backend
    with backend().session(SCHEMA) as conn:
        return fn(conn)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _now_run() -> str:
    """Início de execução com microssegundos: ordena corretamente varreduras iniciadas no mesmo segundo."""
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


# ----------------------------------------------------------------------------- configurações
SETTINGS_DEFAULT = {"include_in_score": False, "epss_threshold": 0.5,
                    "score_weights": {"crítico": 15, "alto": 8, "médio": 3}, "score_cap": 40}


def get_settings() -> dict[str, Any]:
    rows = _run(lambda c: {r[0]: json.loads(r[1]) for r in c.execute("SELECT key, value FROM active_settings")})
    out = {**SETTINGS_DEFAULT, **{k: v for k, v in rows.items() if k in SETTINGS_DEFAULT}}
    env = os.getenv("CTI_ACTIVE_EPSS_THRESHOLD")
    if env and "epss_threshold" not in rows:
        try:
            out["epss_threshold"] = max(0.0, min(1.0, float(env)))
        except ValueError:
            pass
    return out


def save_settings(values: dict[str, Any], actor: str | None = None) -> dict[str, Any]:
    clean: dict[str, Any] = {}
    if "include_in_score" in values:
        clean["include_in_score"] = bool(values["include_in_score"])
    if "epss_threshold" in values:
        try:
            clean["epss_threshold"] = max(0.0, min(1.0, float(values["epss_threshold"])))
        except (TypeError, ValueError) as exc:
            raise ValueError("Limite de EPSS inválido (0 a 1).") from exc
    _run(lambda c: [c.execute("INSERT OR REPLACE INTO active_settings(key,value) VALUES (?,?)", (k, json.dumps(v)))
                    for k, v in clean.items()])
    sf.audit("configuração de achados ativos", None, "ok", json.dumps(clean, ensure_ascii=False), actor)
    return get_settings()


# ----------------------------------------------------------------------------- parsers
def parse_banner(text: str) -> list[dict[str, Any]]:
    """Produto/versão em banners (SSH, HTTP Server, FTP, SMTP, X-Powered-By…)."""
    out, seen = [], set()
    for product, rx, cpe in BANNER_PRODUCTS:
        for m in re.finditer(rx, text or "", re.I):
            ver = m.group(1)
            if (product, ver) in seen:
                continue
            seen.add((product, ver))
            out.append({"product": product, "version": ver, "cpe": cpe})
    return out


def _vtuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def is_eol(product: str, version: str) -> bool:
    limit = EOL_BELOW.get(product)
    if not limit or not version:
        return False
    vt = _vtuple(version)
    if product == "Apache HTTP Server":
        return vt < (2, 4, 0)
    if product == "OpenSSL":
        return vt < (1, 1, 1)
    return vt[:2] < limit


def _hostport(value: str) -> tuple[str, int | None]:
    v = (value or "").strip()
    if "://" in v:
        p = urlsplit(v)
        return (p.hostname or "").lower(), p.port or {"http": 80, "https": 443}.get(p.scheme)
    m = re.fullmatch(r"\[?([0-9a-fA-F:.]+?|[A-Za-z0-9.-]+)\]?:(\d{1,5})", v)
    if m:
        return m.group(1).lower(), int(m.group(2))
    return v.lower(), None


def _fid(target: str, asset: str, port: Any, kind: str, key: str) -> str:
    return hashlib.sha256(f"{target}|{asset}|{port or ''}|{kind}|{key}".lower().encode()).hexdigest()[:24]


def _finding(target, asset, port, kind, key, title, evidence, **kw) -> dict[str, Any]:
    service = kw.pop("service", None) or (PORT_SERVICES.get(int(port)) if port else None)
    return {"id": _fid(target, asset, port, kind, key), "target": target, "asset": asset, "port": port, "service": service,
            "kind": kind, "title": title[:300], "evidence": evidence, "cve": kw.pop("cve", None), **kw}


def from_spiderfoot(raw: list[dict[str, Any]], target: str) -> dict[str, Any]:
    """Eventos do SpiderFoot (perfil ativo) → achados + alvos para o nuclei (somente dentro do escopo)."""
    findings: dict[str, dict] = {}
    hosts: set[str] = set()
    urls: set[str] = set()

    def add(f):
        cur = findings.get(f["id"])
        if cur:
            cur.setdefault("modules", set()).update(f.get("modules", set()))
        else:
            findings[f["id"]] = f
    for e in raw:
        if e.get("false_positive"):
            continue
        et, data, src, mod = e["event_type"], str(e.get("data") or ""), str(e.get("source_data") or ""), e.get("module", "")
        data, _ = sf._strip_sf(data)
        if et in ("INTERNET_NAME", "IP_ADDRESS", "IPV6_ADDRESS", "DOMAIN_NAME"):
            hosts.add(data.strip().lower())
        elif et == "TCP_PORT_OPEN":
            host, port = _hostport(data)
            if host and port:
                hosts.add(host)
                if port in HTTP_PORTS:
                    urls.add(f"{HTTP_PORTS[port]}://{host}" + ("" if port in (80, 443) else f":{port}"))
                add(_finding(target, host, port, "porta", str(port), f"Porta {port}/tcp aberta ({PORT_SERVICES.get(port, 'desconhecido')})",
                             "spiderfoot", ip=host if sf._is_ip(host) else None, modules={mod}))
        elif et == "TCP_PORT_OPEN_BANNER":
            host, port = _hostport(src)
            for p in parse_banner(data):
                add(_finding(target, host or target, port, "servico", p["product"], f"{p['product']} {p['version']} (banner)",
                             "banner", product=p["product"], version=p["version"], cpe=p["cpe"], banner=data[:200], modules={mod}))
        elif et in ("WEBSERVER_BANNER", "WEBSERVER_TECHNOLOGY", "SOFTWARE_USED"):
            host, port = _hostport(src)
            if src.startswith(("http://", "https://")):
                urls.add(src.split("?")[0][:300])
            parsed = parse_banner(data)
            for p in parsed:
                add(_finding(target, host or target, port, "servico", p["product"], f"{p['product']} {p['version']} (banner)",
                             "banner", product=p["product"], version=p["version"], cpe=p["cpe"], banner=data[:200], modules={mod}))
            if not parsed:
                add(_finding(target, host or target, port, "tecnologia", data[:80], f"Tecnologia identificada: {data[:120]}",
                             "spiderfoot", modules={mod}))
        elif et == "OPERATING_SYSTEM":
            host, _p = _hostport(src)
            add(_finding(target, host or target, None, "tecnologia", "os:" + data[:60], f"Sistema operacional: {data[:120]}",
                         "spiderfoot", modules={mod}))
        elif et.startswith("SSL_CERTIFICATE_") and et != "SSL_CERTIFICATE_ISSUED":
            host, port = _hostport(src if src else data)
            label = {"SSL_CERTIFICATE_EXPIRED": "Certificado TLS vencido", "SSL_CERTIFICATE_EXPIRING": "Certificado TLS perto de vencer",
                     "SSL_CERTIFICATE_MISMATCH": "Certificado TLS não corresponde ao nome"}.get(et, et)
            add(_finding(target, host or target, port or 443, "certificado", et, f"{label}: {host or data[:80]}", "spiderfoot",
                         modules={mod}))
        elif et.startswith("VULNERABILITY_CVE_"):
            host, port = _hostport(src)
            for cve in re.findall(r"CVE-\d{4}-\d{4,}", data.upper()):
                add(_finding(target, host or target, port, "vulnerabilidade", cve, f"{cve} (associada pelo SpiderFoot)", "spiderfoot",
                             cve=cve, modules={mod}))
    in_scope_hosts = sorted(h for h in hosts if h and sf.in_scope(h))
    nuclei_targets = sorted({u for u in urls if sf.in_scope(_hostport(u)[0])} | set(in_scope_hosts))
    for f in findings.values():
        f["modules"] = sorted(f.get("modules") or [])
    return {"findings": list(findings.values()), "hosts": in_scope_hosts, "nuclei_targets": nuclei_targets}


def from_nuclei(results: list[dict[str, Any]], target: str) -> list[dict[str, Any]]:
    out: dict[str, dict] = {}
    for r in results:
        host, port = _hostport(r["matched_at"])
        host = host or _hostport(r.get("host") or "")[0] or target
        if not sf.in_scope(host):
            continue  # nunca registra nada fora do escopo autorizado
        base = {"template_id": r["template_id"], "matched_at": r["matched_at"][:300], "nuclei_severity": r["severity"],
                "extracted": r.get("extracted") or [], "tags": r.get("tags") or [], "description": r.get("description"),
                "remediation_hint": r.get("remediation"), "ip": r.get("ip") or None}
        if r["cves"]:
            for cve in r["cves"]:
                f = _finding(target, host, port, "vulnerabilidade", cve, f"{cve} — {r['name']}", "nuclei", cve=cve,
                             cvss=r.get("cvss"), epss=r.get("epss"), epss_percentile=r.get("epss_percentile"), **base)
                out[f["id"]] = f
        else:
            f = _finding(target, host, port, "exposicao", r["template_id"], r["name"], "nuclei", **base)
            out[f["id"]] = f
    return list(out.values())


def from_dnsx(records: list[dict[str, Any]], target: str) -> list[dict[str, Any]]:
    out = []
    for r in records:
        if r.get("takeover_cname") and sf.in_scope(r["host"]):
            out.append(_finding(target, r["host"], None, "takeover", r["takeover_cname"],
                                f"Possível subdomain takeover: {r['host']} → {r['takeover_cname']} (CNAME pendente)", "dnsx",
                                cname=r["takeover_cname"], rcode=r.get("rcode")))
    return out


def from_naabu(ports: list[dict[str, Any]], target: str) -> list[dict[str, Any]]:
    out = []
    for p in ports:
        host = p["host"]
        if not sf.in_scope(host) and not (p.get("ip") and sf.in_scope(p["ip"])):
            continue
        out.append(_finding(target, host, p["port"], "porta", str(p["port"]),
                            f"Porta {p['port']}/tcp aberta ({PORT_SERVICES.get(p['port'], 'desconhecido')})", "naabu",
                            ip=p.get("ip") or None))
    return out


def from_shodan(hosts: dict[str, dict[str, Any]], ip_hosts: dict[str, list[str]], target: str) -> list[dict[str, Any]]:
    """Dados PASSIVOS do Shodan (por IP) → achados nos nomes autorizados que resolvem para o IP (mesma chave do naabu/httpx)."""
    out = []
    for ip, h in hosts.items():
        names = [n for n in ip_hosts.get(ip, []) if sf.in_scope(n)] or ([ip] if sf.in_scope(ip) else [])
        for name in names:
            for svc in h.get("services") or []:
                port = svc.get("port")
                if not port:
                    continue
                if (svc.get("transport") or "tcp") == "tcp":
                    out.append(_finding(target, name, port, "porta", str(port),
                                        f"Porta {port}/tcp aberta ({PORT_SERVICES.get(port, svc.get('module') or 'desconhecido')})", "shodan",
                                        ip=ip, shodan_seen=svc.get("timestamp")))
                if svc.get("product"):
                    vp = None
                    for c in svc.get("cpe") or []:
                        m = re.match(r"cpe:(?:2\.3:|/)a:([^:]+):([^:]+)", str(c))
                        if m:
                            vp = f"{m.group(1)}:{m.group(2)}"
                            break
                    out.append(_finding(target, name, port, "servico", svc["product"], f"{svc['product']} {svc.get('version') or ''} (Shodan)".strip(),
                                        "shodan", product=svc["product"], version=svc.get("version"), cpe=vp, ip=ip,
                                        banner=svc.get("http_server") or None))
                for cve in svc.get("vulns") or []:
                    out.append(_finding(target, name, port, "vulnerabilidade", cve, f"{cve} — indexada pelo Shodan ({svc.get('product') or 'serviço'})",
                                        "shodan", cve=cve, product=svc.get("product"), version=svc.get("version"), ip=ip))
            per_service = {c for svc in h.get("services") or [] for c in svc.get("vulns") or []}
            for cve in sorted(set(h.get("vulns") or []) - per_service):
                for name in names:
                    out.append(_finding(target, name, None, "vulnerabilidade", cve, f"{cve} — indexada pelo Shodan (host)", "shodan", cve=cve, ip=ip))
    return out


def from_httpx(live: list[dict[str, Any]], target: str) -> list[dict[str, Any]]:
    out = []
    for w in live:
        host, port = _hostport(w["url"])
        if not sf.in_scope(host):
            continue
        for b in parse_banner(w.get("server") or ""):
            out.append(_finding(target, host, port, "servico", b["product"], f"{b['product']} {b['version']} (cabeçalho Server)", "httpx",
                                product=b["product"], version=b["version"], cpe=b["cpe"], banner=w.get("server")))
        for t in w.get("tech") or []:
            out.append(_finding(target, host, port, "tecnologia", t, f"Tecnologia web: {t}", "httpx"))
        na = w.get("tls_not_after")
        if na and str(na)[:10] < datetime.now(timezone.utc).date().isoformat():
            out.append(_finding(target, host, port or 443, "certificado", "SSL_CERTIFICATE_EXPIRED",
                                f"Certificado TLS vencido: {host} (expirou em {str(na)[:10]})", "httpx"))
    return out


def save_inventory(run_id: str, target: str, assets: dict[str, dict[str, Any]]) -> int:
    now = _now()

    def go(c):
        for host, a in assets.items():
            c.execute("INSERT INTO active_assets(target,host,in_scope,ips_json,cnames_json,takeover,ports_json,http_json,sources_json,"
                      "first_seen,last_seen,last_run) VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(target,host) DO UPDATE SET "
                      "in_scope=excluded.in_scope, ips_json=excluded.ips_json, cnames_json=excluded.cnames_json, takeover=excluded.takeover, "
                      "ports_json=excluded.ports_json, http_json=excluded.http_json, sources_json=excluded.sources_json, "
                      "last_seen=excluded.last_seen, last_run=excluded.last_run",
                      (target, host, int(bool(a.get("in_scope"))), json.dumps(sorted(set(a.get("ips") or []))),
                       json.dumps(a.get("cnames") or []), a.get("takeover"), json.dumps(sorted(set(a.get("ports") or []))),
                       json.dumps(a.get("http") or [], ensure_ascii=False), json.dumps(sorted(set(a.get("sources") or []))), now, now, run_id))
    _run(go)
    return len(assets)


def inventory(target: str | None = None) -> list[dict[str, Any]]:
    sql, args = "SELECT * FROM active_assets", []
    if target:
        sql += " WHERE target=?"
        args.append(target)
    rows = _run(lambda c: [dict(r) for r in c.execute(sql + " ORDER BY in_scope DESC, host LIMIT 5000", args)])
    for r in rows:
        for k in ("ips", "cnames", "ports", "http", "sources"):
            r[k] = json.loads(r.pop(k + "_json") or "[]")
        r["in_scope"] = bool(r["in_scope"])
    return rows


# ----------------------------------------------------------------------------- feeds (KEV, EPSS, NVD) com cache
def _cache_get(key: str, ttl: int) -> Any:
    row = _run(lambda c: c.execute("SELECT at, value FROM active_cache WHERE key=?", (key,)).fetchone())
    return json.loads(row[1]) if row and time.time() - row[0] < ttl else None


def _cache_set(key: str, value: Any) -> None:
    _run(lambda c: c.execute("INSERT OR REPLACE INTO active_cache(key,at,value) VALUES (?,?,?)",
                             (key, time.time(), json.dumps(value, ensure_ascii=False))))


def _get_json(url: str, params: dict | None = None) -> Any:
    cfg = settings()
    if not cfg.external_lookups:
        raise PermissionError("consultas externas desativadas")
    r = requests.get(url, params=params, timeout=max(30, cfg.request_timeout), headers={"User-Agent": f"CTI/{__version__}"})
    r.raise_for_status()
    return r.json()


def kev_catalog() -> dict[str, dict[str, Any]]:
    if "kev" in HOOKS:
        return HOOKS["kev"]()
    cached = _cache_get("kev", 86400)
    if cached is None:
        try:
            data = _get_json(KEV_URL)
            cached = {v["cveID"]: {k: v.get(k) for k in ("dueDate", "requiredAction", "knownRansomwareCampaignUse", "dateAdded",
                                                         "vendorProject", "product", "vulnerabilityName")}
                      for v in data.get("vulnerabilities", []) if v.get("cveID")}
            _cache_set("kev", cached)
        except (requests.RequestException, ValueError, PermissionError):
            stale = _run(lambda c: c.execute("SELECT value FROM active_cache WHERE key='kev'").fetchone())
            cached = json.loads(stale[0]) if stale else {}
    return cached


def epss_scores(cves: list[str]) -> dict[str, dict[str, float]]:
    if "epss" in HOOKS:
        return HOOKS["epss"](cves)
    out, todo = {}, []
    for c in cves:
        hit = _cache_get("epss:" + c, 86400)
        if hit is not None:
            out[c] = hit
        else:
            todo.append(c)
    for i in range(0, len(todo), 80):
        try:
            data = _get_json(EPSS_URL + ",".join(todo[i:i + 80]))
            for d in data.get("data", []):
                val = {"epss": float(d.get("epss", 0)), "percentile": float(d.get("percentile", 0))}
                out[d["cve"]] = val
                _cache_set("epss:" + d["cve"], val)
        except (requests.RequestException, ValueError, PermissionError, KeyError, TypeError):
            break
    return out


def nvd_candidates(cpe: str, version: str) -> list[dict[str, Any]]:
    """CVEs do NVD para cpe:2.3:a:<fornecedor>:<produto>:<versão> — sempre CANDIDATAS (validar no ativo)."""
    if not cpe or not re.fullmatch(r"[a-z0-9_.-]+:[a-z0-9_.-]+", cpe) or not re.fullmatch(r"[0-9a-z.]+", version or ""):
        return []
    if "nvd" in HOOKS:
        return HOOKS["nvd"](cpe, version)
    key = f"nvd:{cpe}:{version}"
    cached = _cache_get(key, 7 * 86400)
    if cached is not None:
        return cached
    try:
        data = _get_json(NVD_URL, {"cpeName": f"cpe:2.3:a:{cpe}:{version}:*:*:*:*:*:*:*", "resultsPerPage": 40})
    except (requests.RequestException, ValueError, PermissionError):
        return []
    out = []
    for v in data.get("vulnerabilities", [])[:40]:
        c = v.get("cve", {})
        score = None
        for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
            for m in (c.get("metrics") or {}).get(k, []) or []:
                score = score or (m.get("cvssData") or {}).get("baseScore")
        out.append({"cve": c.get("id"), "cvss": score,
                    "description": next((d.get("value") for d in c.get("descriptions", []) if d.get("lang") == "en"), "")[:300]})
    _cache_set(key, out)
    return out


# ----------------------------------------------------------------------------- enriquecimento e prioridade
def enrich(findings: list[dict[str, Any]], kev: dict | None = None, active_checked: bool | None = None) -> list[dict[str, Any]]:
    """Banner → CVEs candidatas; todas as CVEs → KEV/EPSS; prioridade, severidade e recomendação."""
    extra = []
    for f in findings:
        if f["kind"] == "servico" and f.get("cpe") and f.get("version"):
            for c in nvd_candidates(f["cpe"], f["version"])[:25]:
                if c.get("cve"):
                    extra.append(_finding(f["target"], f["asset"], f.get("port"), "vulnerabilidade", c["cve"],
                                          f"{c['cve']} — {f['product']} {f['version']} (candidata)", "banner", cve=c["cve"],
                                          cvss=c.get("cvss"), product=f["product"], version=f["version"],
                                          description=c.get("description")))
    merged: dict[str, dict] = {}
    srcs: dict[str, set] = {}
    for f in findings + extra:
        srcs.setdefault(f["id"], set()).add(f["evidence"])
        cur = merged.get(f["id"])
        if not cur:
            merged[f["id"]] = f
            continue
        if f["evidence"] == "nuclei" and cur["evidence"] != "nuclei":
            f = {**cur, **{k: v for k, v in f.items() if v not in (None, "", [])}, "also_banner": True}
            merged[f["id"]] = f
        elif cur["evidence"] == "shodan" and f["evidence"] != "shodan":  # evidência ativa prevalece; dados do Shodan complementam
            merged[f["id"]] = {**{k: v for k, v in cur.items() if v not in (None, "", [])}, **{k: v for k, v in f.items() if v not in (None, "", [])}}
    if active_checked is None:
        active_checked = any(e in ("naabu", "spiderfoot", "httpx", "nuclei", "banner") for ss in srcs.values() for e in ss)
    # porta observada ativamente no mesmo nome ou IP (o Shodan indexa por IP; a varredura pode ter usado outro nome do mesmo IP)
    seen = set()
    for fid, f in merged.items():
        if f.get("port") and srcs.get(fid, set()) - {"shodan"}:
            seen.add((f["asset"], int(f["port"])))
            if f.get("ip"):
                seen.add((f["ip"], int(f["port"])))
    for fid, f in merged.items():
        ss = srcs.get(fid, {f["evidence"]})
        f["sources"] = sorted(ss)
        if "shodan" in ss:
            if f["kind"] == "vulnerabilidade" and ss - {"shodan"}:  # CVE só é confirmada pelo nuclei, nunca por banner/índice
                f["shodan_crosscheck"] = SHODAN_CROSS["vuln_nuclei" if "nuclei" in ss else "vuln_banner"]
            elif ss - {"shodan"}:
                f["shodan_crosscheck"] = SHODAN_CROSS["both"]
            elif f["kind"] in ("porta", "servico") and f.get("port") and \
                    ((f["asset"], int(f["port"])) in seen or (f.get("ip"), int(f["port"])) in seen):
                f["shodan_crosscheck"] = SHODAN_CROSS["both" if f["kind"] == "porta" else "port"]
            else:
                f["shodan_crosscheck"] = SHODAN_CROSS["only" if active_checked else "unchecked"]
    kev = kev if kev is not None else kev_catalog()
    cves = sorted({f["cve"] for f in merged.values() if f.get("cve")})
    epss = epss_scores(cves) if cves else {}
    thr = get_settings()["epss_threshold"]
    for f in merged.values():
        k = kev.get(f.get("cve") or "")
        e = epss.get(f.get("cve") or "") or {}
        if e:
            f["epss"], f["epss_percentile"] = e.get("epss"), e.get("percentile")
        f["kev"], f["ransomware"] = bool(k), bool(k and str(k.get("knownRansomwareCampaignUse")).lower() == "known")
        f["kev_due"], f["kev_action"] = (k or {}).get("dueDate"), (k or {}).get("requiredAction")
    _exploits(list(merged.values()), thr)
    try:  # v2.4.0: vulnx (KEV/EPSS/CVSS/PoC/template nuclei por CVE) — opcional, nunca bloqueia o enriquecimento
        from . import vulnx
        vulnx.enrich_findings(list(merged.values()))
    except Exception:  # noqa: BLE001
        pass
    for f in merged.values():
        prioritize(f, thr)
    return list(merged.values())


def _exploits(findings: list[dict[str, Any]], thr: float) -> None:
    """v2.4.0: metadados de exploits públicos por CVE (Shodan Exploits API, com cache e limite de créditos)."""
    from . import shodan_api
    try:
        if not shodan_api.usable():
            return
    except Exception:  # noqa: BLE001
        return
    order = sorted((f for f in findings if f.get("cve")),
                   key=lambda f: (not f.get("kev"), (f.get("epss") or 0) < thr, f.get("evidence") != "nuclei", -(f.get("cvss") or 0)))
    res = shodan_api.exploits_for_cves([f["cve"] for f in order])
    for f in findings:
        r = res["results"].get((f.get("cve") or "").upper())
        if r is None:
            continue
        f["exploit_public"] = bool(r.get("available"))
        f["exploit_sources"] = r.get("sources") or []
        f["exploits"] = [{k: e.get(k) for k in ("source", "id", "date", "title", "link")} for e in (r.get("exploits") or [])[:5]]
    if res["notes"]:
        for f in findings:
            if f.get("cve") and "exploit_public" not in f:
                f["exploit_note"] = res["notes"][0][:200]


def prioritize(f: dict[str, Any], epss_threshold: float = 0.5) -> dict[str, Any]:
    port, service = f.get("port"), f.get("service") or ""
    cvss, epss = f.get("cvss") or 0, f.get("epss") or 0
    eol = f["kind"] == "servico" and is_eol(f.get("product") or "", f.get("version") or "")
    risky = f["kind"] in ("porta", "exposicao") and ((port in CRITICAL_EXPOSED) or (port in ADMIN_PANELS) or
                                                     any(t in (f.get("tags") or []) for t in ("panel", "exposure", "misconfig")))
    if f.get("kev") and f.get("ransomware"):
        prio, sev = 1, "crítico"
    elif f.get("kev"):
        prio, sev = 2, "crítico"
    elif f.get("cve") and epss >= epss_threshold and f.get("exploit_public"):
        prio, sev = 3, "crítico"
    elif f.get("cve") and epss >= epss_threshold:
        prio, sev = 4, "alto"
    elif f.get("cve") and cvss >= 7:
        prio, sev = 5, "alto" if cvss < 9 else "crítico"
    elif risky or eol or f["kind"] == "certificado" and "VENCIDO" in f["title"].upper():
        prio = 6
        critical_exposure = port in CRITICAL_EXPOSED or port in ADMIN_PANELS or service in DB_SERVICES or \
            (f["kind"] == "exposicao" and f.get("nuclei_severity") in ("high", "critical"))
        sev = "crítico" if critical_exposure else "alto" if eol else "médio"
    else:
        prio = 7
        sev = {"critical": "alto", "high": "alto", "medium": "médio"}.get(f.get("nuclei_severity") or "", None) or \
            ("médio" if f.get("cve") else "baixo" if f["kind"] in ("porta", "certificado") else "informativo")
    if f["kind"] == "takeover":
        prio, sev = 6, "alto"
    if f["kind"] == "tls":  # v2.4.0: postura TLS (tlsx) — severidade calculada em cti/tlsx_posture.py
        sev = f.get("tls_severity") or "baixo"
        prio = 6 if sev in ("crítico", "alto") else 7
    f.update(priority=prio, severity=sev, eol=eol, recommendation=recommendation(f, eol))
    f["evidence_label"] = evidence_label(f)
    return f


def recommendation(f: dict[str, Any], eol: bool = False) -> str:
    if f["kind"] == "tls":
        return (f.get("remediation_hint") or "Corrigir a configuração TLS do serviço.")[:400]
    if f["kind"] == "takeover":
        return (f"CNAME para {f.get('cname')} sem recurso ativo: remova o registro DNS ou recrie o recurso no provedor "
                "(possível subdomain takeover — candidato, validar).")
    if f.get("kev"):
        return (f"Prioridade máxima: {f.get('kev_action') or 'aplicar a correção do fornecedor'} "
                f"(prazo de referência CISA: {f.get('kev_due') or '—'}). Validar no ativo após corrigir.")
    if f.get("cve"):
        alvo = f"{f.get('product')} {f.get('version')}".strip() if f.get("product") else "o componente afetado"
        extra = (" Exploit público disponível (" + ", ".join(f.get("exploit_sources") or ["fonte não informada"]) + "): tratar com urgência."
                 if f.get("exploit_public") else "")
        return f"Atualizar {alvo} para versão corrigida ({f['cve']}, ver NVD/fornecedor) e validar no ativo.{extra}"
    if f["kind"] == "exposicao":
        return (f.get("remediation_hint") or "Corrigir a exposição/configuração apontada pelo template e restringir o acesso.")[:400]
    service = f.get("service") or ""
    if service in EXPOSURE_ADVICE:
        return EXPOSURE_ADVICE[service]
    if service in DB_SERVICES:
        return "Não expor banco de dados à internet; restringir por firewall/allowlist e exigir TLS."
    if f.get("port") in ADMIN_PANELS:
        return "Painel administrativo exposto: restringir à rede de gestão/VPN e exigir MFA."
    if eol:
        return f"{f.get('product')} {f.get('version')} está fora de suporte: planejar atualização para versão suportada."
    if f["kind"] == "certificado":
        return "Renovar/corrigir o certificado TLS e automatizar a renovação."
    if f["kind"] == "porta":
        return "Confirmar se a porta precisa estar exposta; fechar na borda se não for necessária."
    return "Registro informativo; revisar no inventário do ativo."


def sort_key(f: dict[str, Any]) -> tuple:
    return (f.get("priority", 9), f.get("status") == "corrigido", not f.get("exploit_public"), f.get("evidence") != "nuclei",
            -(f.get("cvss") or 0),
            -(f.get("epss") or 0), SEV_ORDER.get(f.get("severity"), 9), f.get("asset") or "", f.get("port") or 0)


# ----------------------------------------------------------------------------- persistência, histórico e diferença
COLUMNS = ("asset", "ip", "port", "service", "product", "version", "kind", "cve", "title", "evidence", "template_id",
           "matched_at", "cvss", "epss", "epss_percentile", "kev", "kev_due", "kev_action", "ransomware", "priority",
           "severity", "recommendation")


def persist(run_id: str, target: str, findings: list[dict[str, Any]], covered: set[str],
            covered_assets: set[str] | None = None, new_out: list[str] | None = None) -> dict[str, int]:
    """Grava os achados do run e atualiza status: novo → persistente → corrigido (só nas evidências cobertas pelo run).

    ``covered_assets`` (v2.4.0, tlsx): só marca "corrigido" nos ativos efetivamente verificados nesta execução (um host
    que não respondeu mantém os achados anteriores). ``new_out`` recebe os ids que ficaram "novo" (gatilho do notify)."""
    now = _now()
    counts = {"novos": 0, "persistentes": 0, "corrigidos": 0, "total": len(findings)}

    def go(c):
        ids = {f["id"] for f in findings}
        for f in findings:
            data = {k: v for k, v in f.items() if k not in COLUMNS and k not in ("id", "target", "status")}
            vals = [f.get(k) for k in COLUMNS]
            vals[COLUMNS.index("kev")] = int(bool(f.get("kev")))
            vals[COLUMNS.index("ransomware")] = int(bool(f.get("ransomware")))
            row = c.execute("SELECT status FROM active_findings WHERE id=?", (f["id"],)).fetchone()
            if row:
                status = "persistente" if row[0] in ("novo", "persistente") else "novo"
                if row[0] == "corrigido":
                    data["reapareceu_em"] = now
                counts["persistentes" if status == "persistente" else "novos"] += 1
                if status == "novo" and new_out is not None:
                    new_out.append(f["id"])
                c.execute("UPDATE active_findings SET " + ",".join(f"{k}=?" for k in COLUMNS) +
                          ", status=?, last_seen=?, last_run=?, corrected_run=NULL, data_json=? WHERE id=?",
                          vals + [status, now, run_id, json.dumps(data, ensure_ascii=False, default=list), f["id"]])
            else:
                counts["novos"] += 1
                if new_out is not None:
                    new_out.append(f["id"])
                c.execute("INSERT INTO active_findings(id,target," + ",".join(COLUMNS) +
                          ",status,validated,first_seen,last_seen,first_run,last_run,data_json) VALUES (" +
                          ",".join("?" * (len(COLUMNS) + 9)) + ")",
                          [f["id"], target] + vals + ["novo", 0, now, now, run_id, run_id,
                                                      json.dumps(data, ensure_ascii=False, default=list)])
            c.execute("INSERT OR IGNORE INTO active_run_findings(run_id,finding_id) VALUES (?,?)", (run_id, f["id"]))
        for fid, ev, asset in c.execute("SELECT id, evidence, asset FROM active_findings WHERE target=? AND status IN ('novo','persistente')",
                                        (target,)).fetchall():
            if fid not in ids and ev in covered and (covered_assets is None or asset in covered_assets):
                c.execute("UPDATE active_findings SET status='corrigido', corrected_run=? WHERE id=?", (run_id, fid))
                counts["corrigidos"] += 1
    _run(go)
    return counts


def _row(r) -> dict[str, Any]:
    d = dict(r)
    d.update(json.loads(d.pop("data_json") or "{}"))
    d["kev"], d["ransomware"], d["validated"] = bool(d["kev"]), bool(d["ransomware"]), bool(d["validated"])
    d["evidence_label"] = evidence_label(d)
    d["priority_label"] = PRIORITY_LABELS.get(d["priority"], "")
    return d


def _graph_links(cve: str | None) -> list[dict[str, Any]]:
    if not cve:
        return []
    try:
        from .knowledge.store import kb
        with kb() as s:
            vid = s.find_alias(f"name:vulnerability:{cve.lower()}")
            if not vid:
                return []
            rows = s.c.execute("SELECT source_ref, target_ref, relationship_type FROM kb_relationships WHERE target_ref=? OR source_ref=?",
                               (vid, vid)).fetchall()
            out = []
            for src, tgt, rel in rows:
                n = s.node(tgt if src == vid else src)
                if n and n["type"] in ("intrusion-set", "threat-actor", "malware", "campaign", "attack-pattern", "tool"):
                    out.append({"id": n["id"], "name": n["name"], "type": n["type"], "relationship": rel})
            return out[:8]
    except Exception:  # noqa: BLE001 - enriquecimento opcional
        return []


def list_findings(target: str | None = None, status: str | None = None, severity: str | None = None,
                  evidence: str | None = None, include_fixed: bool = True, limit: int = 2000) -> list[dict[str, Any]]:
    sql, args = "SELECT * FROM active_findings WHERE 1=1", []
    for col, val in (("target", target), ("status", status), ("severity", severity), ("evidence", evidence)):
        if val:
            sql += f" AND {col}=?"
            args.append(val)
    if not include_fixed and not status:
        sql += " AND status<>'corrigido'"
    rows = [_row(r) for r in _run(lambda c: c.execute(sql + " LIMIT ?", args + [max(1, min(10000, int(limit)))]).fetchall())]
    rows.sort(key=sort_key)
    for i, r in enumerate(rows, 1):
        r["rank"] = i
        r["graph_links"] = _graph_links(r.get("cve")) if r.get("cve") else []
    return rows


def runs(target: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
    sql, args = "SELECT * FROM active_runs", []
    if target:
        sql += " WHERE target=?"
        args.append(target)
    rows = _run(lambda c: [dict(r) for r in c.execute(sql + " ORDER BY started_at DESC LIMIT ?", args + [int(limit)])])
    for r in rows:
        r["counts"] = json.loads(r.pop("counts_json") or "{}")
    return rows


def get_run(run_id: str) -> dict[str, Any]:
    r = _run(lambda c: c.execute("SELECT * FROM active_runs WHERE run_id=?", (str(run_id)[:64],)).fetchone())
    if not r:
        raise LookupError("Varredura não encontrada.")
    d = dict(r)
    d["counts"] = json.loads(d.pop("counts_json") or "{}")
    return d


def diff(target: str) -> dict[str, Any]:
    done = [r for r in runs(target) if r["status"] == "concluída"]
    if not done:
        return {"target": target, "run": None, "previous": None, "novos": [], "corrigidos": [], "persistentes": []}
    last = done[0]["run_id"]
    rows = list_findings(target)
    return {"target": target, "run": last, "previous": done[1]["run_id"] if len(done) > 1 else None,
            "novos": [r for r in rows if r["first_run"] == last and r["status"] == "novo"],
            "corrigidos": [r for r in rows if r.get("corrected_run") == last],
            "persistentes": [r for r in rows if r["last_run"] == last and r["status"] == "persistente"]}


def kpis(target: str | None = None) -> dict[str, Any]:
    rows = list_findings(target)
    open_rows = [r for r in rows if r["status"] != "corrigido"]
    last = next((r for r in runs(target) if r["status"] == "concluída"), None)
    s = get_settings()
    return {"target": target, "ativos_varridos": len({r["asset"] for r in rows}),
            "portas_abertas": sum(r["kind"] == "porta" for r in open_rows),
            "cves_kev": len({r["cve"] for r in open_rows if r["kev"]}),
            "uso_ransomware": len({r["cve"] for r in open_rows if r["ransomware"]}),
            "confirmados_nuclei": sum(r["evidence"] == "nuclei" for r in open_rows),
            "corrigidos_ultima": (last or {}).get("counts", {}).get("corrigidos", 0),
            "abertos": len(open_rows), "ultima_varredura": (last or {}).get("finished_at"),
            "score": score_adjustment(target) if s["include_in_score"] else None, "include_in_score": s["include_in_score"]}


def score_adjustment(domain: str | None) -> dict[str, Any]:
    """Desconto no score da postura externa por achados ATIVOS VALIDADOS e abertos (opção do administrador)."""
    s = get_settings()
    rows = [r for r in list_findings(domain) if r["validated"] and r["status"] != "corrigido" and r.get("evidence") != "tlsx"]
    w = s["score_weights"]
    raw = sum(w.get(r["severity"], 0) for r in rows)
    return {"enabled": s["include_in_score"], "validated_open": len(rows), "deduction": min(s["score_cap"], raw),
            "weights": w, "cap": s["score_cap"]}


def set_validated(fid: str, validated: bool, actor: str | None = None) -> dict[str, Any]:
    n = _run(lambda c: c.execute("UPDATE active_findings SET validated=? WHERE id=?", (int(bool(validated)), str(fid)[:40])).rowcount)
    if not n:
        raise LookupError("Achado não encontrado.")
    sf.audit("achado validado" if validated else "validação removida", fid, "ok", "", actor)
    return {"id": fid, "validated": bool(validated)}


PLAN_FIELDS = [("rank", "Ordem"), ("priority_label", "Prioridade"), ("severity", "Severidade"), ("asset", "Ativo"), ("port", "Porta"),
               ("service", "Serviço"), ("product", "Produto"), ("version", "Versão"), ("cve", "CVE"), ("kev", "CISA KEV"),
               ("kev_due", "Prazo KEV"), ("ransomware", "Uso por ransomware"), ("exploit_public", "Exploit público"), ("epss", "EPSS"), ("epss_percentile", "Percentil EPSS"),
               ("evidence_label", "Evidência"), ("status", "Status"), ("recommendation", "Recomendação"),
               ("kev_action", "Ação exigida (CISA)"), ("title", "Achado")]


def remediation_plan(target: str | None = None, fmt: str = "json") -> dict[str, Any] | str:
    rows = [r for r in list_findings(target) if r["status"] != "corrigido" and r["priority"] <= 6]
    for i, r in enumerate(rows, 1):
        r["rank"] = i
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf, delimiter=";")
        w.writerow([h for _, h in PLAN_FIELDS])
        for r in rows:
            w.writerow([("sim" if r.get(k) is True else "não" if r.get(k) is False else r.get(k) if r.get(k) is not None else "")
                        for k, _ in PLAN_FIELDS])
        return buf.getvalue()
    if fmt == "md":
        lines = [f"# Plano de correção — {target or 'todos os alvos'}", "",
                 f"Gerado pelo CTI v{__version__} em {_now()}. Ordem: {PRIORITY_ORDER_TEXT}. "
                 "Exploit público = metadados do Shodan Exploits (nunca código). Achados de banner são **candidatos — validar no ativo**.", ""]
        for r in rows:
            lines.append(f"{r['rank']}. **[{r['severity'].upper()}] {r['asset']}{':' + str(r['port']) if r.get('port') else ''} — "
                         f"{r['title']}**")
            extra = [x for x in (f"CVE {r['cve']}" if r.get("cve") else "", "CISA KEV" + (f" (prazo {r['kev_due']})" if r.get("kev_due") else "")
                                 if r["kev"] else "", "usada por ransomware" if r["ransomware"] else "",
                                 f"EPSS {r['epss']:.2f}" if r.get("epss") is not None else "", r["evidence_label"]) if x]
            lines.append(f"   - {' · '.join(extra)}")
            lines.append(f"   - Ação: {r['recommendation']}")
        return "\n".join(lines) + "\n"
    return {"target": target, "generated_at": _now(), "items": rows, "count": len(rows),
            "order": [PRIORITY_LABELS[i] for i in range(1, 6)]}


# ----------------------------------------------------------------------------- grafo de conhecimento
def to_graph(run_id: str, findings: list[dict[str, Any]], when: str | None = None, assets: dict | None = None) -> int:
    from .knowledge import stix
    from .knowledge.store import kb
    n = 0
    with kb() as s:
        reps = {}
        for ev, src, label in (("nuclei", "nuclei", "nuclei"), ("banner", "spiderfoot", "SpiderFoot ativo"),
                               ("spiderfoot", "spiderfoot", "SpiderFoot ativo")):
            if any(f["evidence"] == ev for f in findings) and src not in reps:
                reps[src] = s.report(("active", run_id, src), f"{label} {datetime.now(timezone.utc):%d/%m/%Y} — varredura {run_id[:8]}",
                                     src, when, confidence=80 if src == "nuclei" else 50, labels=["vulnerability"], origin="varredura-ativa")
        if assets:
            rep = s.report(("active", run_id, "projectdiscovery"), f"ProjectDiscovery {datetime.now(timezone.utc):%d/%m/%Y} — inventário "
                           f"{run_id[:8]}", "projectdiscovery", when, confidence=70, labels=["observed-data"], origin="varredura-ativa")
            ident = s.source_identity("projectdiscovery")
            for host, a in list(assets.items())[:2000]:
                if not a.get("in_scope") or sf._is_ip(host):
                    continue
                try:
                    dom = s.observable("domain", host, origin="varredura-ativa")
                except ValueError:
                    continue
                s.link(rep, dom, 70, "host descoberto/resolvido (" + ", ".join(sorted(set(a.get("sources") or []))) + ")")
                for ip in sorted(set(a.get("ips") or []))[:8]:
                    try:
                        io_ = s.observable("ipv6" if ":" in ip else "ipv4", ip, origin="varredura-ativa")
                    except ValueError:
                        continue
                    s.link(rep, io_, 70, f"endereço de {host}")
                    s.relate(dom, "related-to", io_, rep, 70, f"{host} resolve para {ip} (dnsx/naabu)", "varredura-ativa", ident)
        for f in findings:
            if f["kind"] not in ("vulnerabilidade", "servico", "exposicao"):
                continue
            src = {"nuclei": "nuclei", "shodan": "shodan"}.get(f["evidence"], "spiderfoot")
            if src not in reps:
                label = {"nuclei": "nuclei", "shodan": "Shodan"}.get(src, "SpiderFoot ativo / ProjectDiscovery")
                reps[src] = s.report(("active", run_id, src), f"{label} {datetime.now(timezone.utc):%d/%m/%Y} — varredura {run_id[:8]}", src, when,
                                     confidence=35 if src == "shodan" else 50, labels=["vulnerability"], origin="varredura-ativa")
            rep, ident = reps[src], s.source_identity(src)
            asset = f["asset"]
            try:
                obs = s.observable("ipv4" if sf._is_ip(asset) and ":" not in asset else "ipv6" if sf._is_ip(asset) else "domain", asset,
                                   origin="varredura-ativa")
            except ValueError:
                continue
            s.link(rep, obs, 80, f"ativo varrido ({f.get('service') or f.get('port') or 'host'})")
            conf = 90 if f["evidence"] == "nuclei" else 30 if f["evidence"] == "shodan" else 35
            if f.get("product"):
                props = {"name": f["product"], **({"version": f["version"]} if f.get("version") else {})}
                sw = s.upsert_object({"type": "software", "id": stix.sco_id("software", props), **props}, origin="varredura-ativa")
                s.link(rep, sw, conf, f"banner: {f.get('banner') or f['title']}")
                s.relate(obs, "related-to", sw, rep, conf, f"executa {f['product']} {f.get('version') or ''} (porta {f.get('port') or '—'})",
                         "varredura-ativa", ident)
            if f.get("cve"):
                vid = s.named("vulnerability", f["cve"], "varredura-ativa", ident, conf,
                              extra={"external_references": [{"source_name": "cve", "external_id": f["cve"]}]})
                s.link(rep, vid, conf, f["evidence_label"])
                s.relate(obs, "related-to", vid, rep, conf, f"{f['cve']} — {f['evidence_label']}", "varredura-ativa", ident,
                         extra={"x_cti_kev": bool(f.get("kev")), "x_cti_ransomware": bool(f.get("ransomware"))})
                n += 1
    return n


# ----------------------------------------------------------------------------- fluxo "Varrer domínio autorizado"
_jobs_lock = threading.Lock()


def _update_run(run_id: str, **kw) -> None:
    if "counts" in kw:
        kw["counts_json"] = json.dumps(kw.pop("counts"), ensure_ascii=False)
    sets = ",".join(f"{k}=?" for k in kw)
    _run(lambda c: c.execute(f"UPDATE active_runs SET {sets} WHERE run_id=?", list(kw.values()) + [run_id]))


def start_flow(target: str, *, admin_ok: bool, confirm_active: bool, confirm_target: str | None, actor: str | None = None,
               use_spiderfoot: bool = True, modules: list[str] | None = None, use_nuclei: bool = True,
               nuclei_options: dict[str, Any] | None = None, wait: bool = False) -> dict[str, Any]:
    t = sf.normalize_target(target)
    opts = dict(nuclei_options or {})
    danger = [x for x in nuclei.clean_tags(opts.get("allow_dangerous") or []) if x in nuclei.DANGEROUS_TAGS]
    gate = sf.active_gate(t, admin_ok=admin_ok, confirm_active=confirm_active, confirm_target=confirm_target, actor=actor,
                          modules=(modules or []) + (["nuclei"] if use_nuclei else []), action="varrer domínio autorizado")
    run_id = uuid.uuid4().hex[:16]
    _run(lambda c: c.execute("INSERT INTO active_runs(run_id,target,started_at,status,stage,detail,actor,authorization_ref) "
                             "VALUES (?,?,?,?,?,?,?,?)", (run_id, t, _now_run(), "em andamento", "iniciando", "", actor, gate["authorization_ref"])))
    sf.audit("varrer domínio autorizado", t, "iniciada", f"run {run_id}; nuclei={'sim' if use_nuclei else 'não'}"
             + (f"; tags perigosas liberadas: {','.join(danger)}" if danger else ""), actor, gate["authorization_ref"], modules)
    args = (run_id, t, actor, use_spiderfoot, modules, use_nuclei, opts)
    if wait:
        _flow(*args)
    else:
        threading.Thread(target=_flow, args=args, daemon=True, name=f"cti-ativo-{run_id}").start()
    return get_run(run_id)


def cancel_run(run_id: str, actor: str | None = None) -> dict[str, Any]:
    run = get_run(run_id)
    if run["status"] != "em andamento":
        raise ValueError(f"A varredura já está {run['status']}.")
    _update_run(run_id, status="cancelando")
    sf.audit("cancelar varredura", run["target"], "solicitado", f"run {run_id}", actor)
    return get_run(run_id)


def _cancelled(run_id: str) -> bool:
    row = _run(lambda c: c.execute("SELECT status FROM active_runs WHERE run_id=?", (run_id,)).fetchone())
    return bool(row and row[0] == "cancelando")


def _authorized(host: str) -> bool:
    """Alvo ativo somente se coberto pelo escopo com autorização válida (verificado a cada etapa)."""
    row = sf.scope_match(host)
    return bool(row) and sf.authorization_state(row)[0] == "valida"


def _flow(run_id, target, actor, use_spiderfoot, modules, use_nuclei, opts) -> None:
    notes, findings, covered = [], [], set()
    counts: dict[str, Any] = {"subdominios": 0, "fora_escopo": 0, "resolvidos": 0, "takeover": 0, "portas": 0, "web_vivos": 0,
                              "nuclei": 0}
    assets: dict[str, dict[str, Any]] = {}
    is_ip = sf._is_ip(target)
    cancel = lambda: _cancelled(run_id)

    def stage(name: str) -> None:
        if cancel():
            raise pdtools.Cancelled("Execução cancelada pelo usuário.")
        _update_run(run_id, stage=name, counts=counts)

    def asset(h: str) -> dict[str, Any]:
        return assets.setdefault(h, {"in_scope": _authorized(h), "ips": [], "cnames": [], "ports": [], "http": [], "sources": []})

    def tool_note(tool: str, exc: Exception) -> None:
        notes.append(f"{tool}: {str(exc)[:220]}")
        sf.audit(tool, target, "não executado", str(exc)[:300], actor)

    try:
        cfg = settings()
        asset(target)["sources"].append("alvo")
        # 1) subfinder (passivo) — só para domínios autorizados
        if not is_ip:
            stage("subfinder")
            try:
                provider = None
                from .vault import get_runtime_secret
                pc = get_runtime_secret("SUBFINDER_PROVIDER_CONFIG")
                if pc:
                    provider = str(pdtools.write_list(run_id, "provider", [pc]).with_suffix(".yaml"))
                    Path(provider).write_text(pc, encoding="utf-8")
                try:
                    code, out, _err = pdtools.run("subfinder", pdtools.cmd_subfinder(target, provider), cancel_check=cancel)
                finally:
                    if provider:
                        Path(provider).unlink(missing_ok=True)
                        Path(provider).with_suffix(".txt").unlink(missing_ok=True)
                sub = pdtools.parse_subfinder(out, target)
                for h in sub["hosts"]:
                    a = asset(h)
                    a["sources"].append("subfinder")
                counts["subdominios"] = len(sub["hosts"])
                sf.audit("subfinder", target, "concluída", f"run {run_id}; {len(sub['hosts'])} subdomínios", actor)
            except (pdtools.ToolMissing, pdtools.ToolError) as exc:
                tool_note("subfinder", exc)
        counts["fora_escopo"] = sum(1 for a in assets.values() if not a["in_scope"])
        scoped_hosts = sorted(h for h, a in assets.items() if a["in_scope"])
        # 2) dnsx — resolve somente hosts autorizados; aponta CNAMEs pendentes
        if not is_ip:
            stage("dnsx")
            try:
                lst = pdtools.write_list(run_id, "dnsx", scoped_hosts)
                try:
                    _c, out, _e = pdtools.run("dnsx", pdtools.cmd_dnsx(str(lst)), cancel_check=cancel)
                finally:
                    lst.unlink(missing_ok=True)
                dn = pdtools.parse_dnsx(out)
                for r in dn["records"]:
                    a = asset(r["host"])
                    a["ips"] += r["a"] + r["aaaa"]
                    a["cnames"] = r["cname"]
                    a["takeover"] = r["takeover_cname"]
                    a["sources"].append("dnsx")
                counts["resolvidos"] = sum(1 for r in dn["records"] if r["a"] or r["aaaa"])
                tk = from_dnsx(dn["records"], target)
                counts["takeover"] = len(tk)
                findings += tk
                covered.add("dnsx")
                sf.audit("dnsx", target, "concluída", f"run {run_id}; {len(dn['records'])} registros; {len(tk)} candidatos a takeover", actor)
            except (pdtools.ToolMissing, pdtools.ToolError) as exc:
                tool_note("dnsx", exc)
        # 2b) Shodan (PASSIVO, API paga): subdomínios do domínio raiz autorizado + dados indexados dos IPs autorizados
        if shodan_api.usable():
            stage("shodan")
            try:
                sset = shodan_api.get_settings()
                budget = sset["scan_budget"]
                if not is_ip and budget >= 1:
                    try:
                        dd = shodan_api.dns_domain(target, confirm=True)
                        budget -= dd["credits"]
                        for h in dd["subdomains"]:
                            asset(h)["sources"].append("shodan")
                        for r in dd["records"]:
                            if r["type"] in ("A", "AAAA") and r["value"]:
                                a = asset(r["host"])
                                a["ips"].append(r["value"])
                                a["sources"].append("shodan")
                        counts["subdominios"] = len({h for h, a in assets.items() if h != target})
                    except shodan_api.OutOfScope as exc:
                        notes.append(f"Shodan DNS: {exc}")
                ip_hosts: dict[str, list[str]] = {}
                for h, a in assets.items():
                    if a["in_scope"]:
                        for ipv in set(a["ips"]) | ({h} if sf._is_ip(h) else set()):
                            ip_hosts.setdefault(ipv, []).append(h)
                hosts_data: dict[str, dict] = {}
                for ipv in sorted(ip_hosts)[:sset["max_hosts_per_scan"]]:
                    if cancel():
                        raise pdtools.Cancelled("Execução cancelada pelo usuário.")
                    try:
                        hosts_data[ipv] = shodan_api.host(ipv)
                    except shodan_api.NotFound:
                        continue
                sh = from_shodan(hosts_data, ip_hosts, target)
                findings += sh
                counts["shodan"] = len(sh)
                covered.add("shodan")
                sf.audit("shodan (passivo)", target, "concluída", f"run {run_id}; {len(hosts_data)} IPs com dados indexados; "
                                                                  f"{len(sh)} achados", actor)
            except (shodan_api.ShodanError, PermissionError) as exc:
                tool_note("shodan", Exception(shodan_api.redact(exc)))
        else:
            notes.append("Shodan API não configurada: etapa passiva do Shodan pulada")
        active_hosts = sorted(h for h, a in assets.items() if a["in_scope"] and (is_ip or a["ips"] or "dnsx" not in covered))
        naabu_ok = bool(pdtools.binary("naabu")) and pdtools.config("naabu")["enabled"]
        web_targets: set[str] = set()
        # 3) SpiderFoot ativo (banners, TLS, frameworks); varredura de portas dele só se o naabu faltar
        if use_spiderfoot:
            stage("spiderfoot")
            reach = sf.probe(force=True) if cfg.spiderfoot_enabled else {"reachable": False, "message": "SpiderFoot desativado"}
            if not reach["reachable"]:
                notes.append(reach.get("message") or "SpiderFoot indisponível")
            elif not cfg.external_lookups:
                notes.append("SpiderFoot não executado: CTI_EXTERNAL_LOOKUPS=false")
            else:
                mods = list(modules or sf.PROFILES["ativo"]["modules"])
                if naabu_ok:
                    mods = [m for m in mods if m != "sfp_portscan_tcp"]
                scan = sf.start_scan(target, "ativo", modules=mods, confirm_active=True, admin_ok=True, confirm_target=target,
                                     actor=actor, term=None)
                _update_run(run_id, sf_scan_id=scan["scan_id"], used_spiderfoot=1)
                deadline = time.time() + int(os.getenv("CTI_ACTIVE_SF_MAX_MINUTES", "120")) * 60
                poll = max(0.0, float(os.getenv("CTI_ACTIVE_POLL_SECONDS", "15")))
                while sf.scan_status(scan["scan_id"])["status"] in sf.RUNNING_STATUSES and time.time() < deadline:
                    if cancel():
                        sf.stop_scan(scan["scan_id"])
                        raise pdtools.Cancelled("Execução cancelada pelo usuário.")
                    time.sleep(poll)
                parsed = from_spiderfoot(sf.fetch_raw(scan["scan_id"]), target)
                findings += parsed["findings"]
                web_targets |= set(parsed["nuclei_targets"])
                for h in parsed["hosts"]:
                    asset(h)["sources"].append("spiderfoot")
                covered |= {"spiderfoot", "banner"}
                notes.append(f"SpiderFoot: {len(parsed['findings'])} achados")
        # 4) naabu — portas TCP (connect scan, sem privilégios), somente alvos autorizados
        ports: list[dict[str, Any]] = []
        stage("naabu")
        try:
            hosts_now = [h for h in active_hosts if _authorized(h)]
            if not hosts_now:
                raise pdtools.ToolError("nenhum host autorizado para varrer")
            lst = pdtools.write_list(run_id, "naabu", hosts_now)
            try:
                _c, out, _e = pdtools.run("naabu", pdtools.cmd_naabu(str(lst), opts.get("ports")), cancel_check=cancel)
            finally:
                lst.unlink(missing_ok=True)
            ports = [p for p in pdtools.parse_naabu(out)["ports"] if _authorized(p["host"]) or (p.get("ip") and _authorized(p["ip"]))]
            for pr in ports:
                a = asset(pr["host"])
                a["ports"].append(pr["port"])
                if pr.get("ip"):
                    a["ips"].append(pr["ip"])
                a["sources"].append("naabu")
            findings += from_naabu(ports, target)
            counts["portas"] = len(ports)
            covered.add("naabu")
            sf.audit("naabu", target, "concluída", f"run {run_id}; {len(ports)} portas abertas em {len(hosts_now)} hosts", actor)
        except (pdtools.ToolMissing, pdtools.ToolError) as exc:
            tool_note("naabu", exc)
        # 5) httpx — sondagem web; só alvos vivos seguem para o nuclei
        stage("httpx")
        candidates = set(web_targets)
        for pr in ports:
            if pr["port"] in HTTP_PORTS or pr["port"] in (8000, 8008, 8081, 8888, 9443):
                candidates.add(f"{pr['host']}:{pr['port']}")
        candidates |= set(active_hosts)
        candidates = {c for c in candidates if _authorized(_hostport(c)[0] if "://" in c else c.split(":")[0])}
        live_urls: list[str] = []
        try:
            if not candidates:
                raise pdtools.ToolError("nenhum alvo web autorizado")
            lst = pdtools.write_list(run_id, "httpx", sorted(candidates))
            try:
                _c, out, _e = pdtools.run("httpx", pdtools.cmd_httpx(str(lst)), cancel_check=cancel)
            finally:
                lst.unlink(missing_ok=True)
            live = [w for w in pdtools.parse_httpx(out)["live"] if _authorized(_hostport(w["url"])[0])]
            for w in live:
                a = asset(_hostport(w["url"])[0])
                a["http"].append({k: w[k] for k in ("url", "status", "title", "server", "tech", "cdn", "cdn_name")})
                a["sources"].append("httpx")
            findings += from_httpx(live, target)
            live_urls = sorted({w["url"] for w in live})
            counts["web_vivos"] = len(live_urls)
            covered.add("httpx")
            sf.audit("httpx", target, "concluída", f"run {run_id}; {len(live_urls)} serviços web vivos", actor)
        except (pdtools.ToolMissing, pdtools.ToolError) as exc:
            tool_note("httpx", exc)
            live_urls = sorted(c if "://" in c else f"https://{c}" for c in candidates)
        # 6) nuclei — somente alvos vivos e autorizados
        if use_nuclei:
            stage("nuclei")
            try:
                scoped = [u for u in live_urls if _authorized(_hostport(u)[0])] or [u for u in (f"https://{target}",) if not is_ip]
                res = nuclei.run_scan(scoped, run_id, opts.get("severity"), opts.get("tags"), opts.get("rate_limit"),
                                      opts.get("concurrency"), opts.get("allow_dangerous"), cancel_check=cancel)
                nf = from_nuclei(res["results"], target)
                findings += nf
                counts["nuclei"] = len(res["results"])
                covered.add("nuclei")
                _update_run(run_id, used_nuclei=1)
                notes.append(f"nuclei {res.get('version') or ''}: {len(res['results'])} resultados em {res['targets']} alvos"
                             + (f" ({res['invalid_lines']} linhas inválidas ignoradas)" if res["invalid_lines"] else ""))
                sf.audit("nuclei", target, "concluída", f"run {run_id}; {len(res['results'])} resultados; "
                                                         f"{' '.join(res['command'][1:])[:600]}", actor)
            except (nuclei.NucleiMissing, nuclei.NucleiError, ValueError) as exc:
                tool_note("nuclei", exc)
        stage("enriquecimento")
        findings = enrich(findings, active_checked=bool(covered & {"naabu", "spiderfoot", "httpx", "nuclei"}))
        stage("processamento")
        new_ids: list[str] = []
        result = persist(run_id, target, findings, covered, new_out=new_ids)
        counts.update(result)
        notify_new_critical(target, findings, new_ids)
        counts["inventario"] = save_inventory(run_id, target, assets)
        counts["stix"] = to_graph(run_id, findings, assets=assets)
        status = "concluída" if covered else "sem dados"
        _update_run(run_id, stage="concluída", status=status, finished_at=_now(), detail=" · ".join(notes)[:1500], counts=counts)
        sf.audit("varrer domínio autorizado", target, status, f"run {run_id}; {json.dumps(counts, ensure_ascii=False)}", actor)
    except pdtools.Cancelled as exc:
        _update_run(run_id, stage="cancelada", status="cancelada", finished_at=_now(), detail=(" · ".join(notes + [str(exc)]))[:1500],
                    counts=counts)
        sf.audit("varrer domínio autorizado", target, "cancelada", f"run {run_id}", actor)
    except Exception as exc:  # noqa: BLE001 - o run registra o erro; o CTI continua funcionando
        _update_run(run_id, stage="erro", status="erro", finished_at=_now(),
                    detail=(" · ".join(notes) + f" · {type(exc).__name__}: {exc}")[:1500], counts=counts)
        sf.audit("varrer domínio autorizado", target, "erro", f"run {run_id}: {type(exc).__name__}: {str(exc)[:200]}", actor)


def notify_new_critical(target: str, findings: list[dict[str, Any]], new_ids: list[str]) -> None:
    """v2.4.0: achados críticos NOVOS → notify (só se o administrador ligou o evento; nunca evidência bruta)."""
    new = set(new_ids)
    items = [{"key": f["id"], "title": f["title"], "asset": f["asset"], "port": f.get("port"), "severity": f.get("severity"),
              "label": PRIORITY_LABELS.get(f.get("priority"), ""), "cve": f.get("cve"), "tlp": "TLP:AMBER"}
             for f in findings if f["id"] in new and f.get("severity") == "crítico"]
    if not items:
        return
    try:
        from . import notify
        notify.emit("critical_finding", items, context=target)
    except Exception:  # noqa: BLE001 - notificação nunca interrompe a varredura
        pass


def process_scan(scan_id: str, actor: str | None = None) -> dict[str, Any]:
    """Processa um escaneamento ativo já concluído no SpiderFoot (sem nova varredura)."""
    local = sf._local_scan(sf.validate_scan_id(scan_id))
    if not local:
        raise LookupError("Escaneamento não registrado pelo CTI.")
    if local["profile"] != "ativo":
        raise ValueError("Somente escaneamentos do perfil ativo geram achados ativos.")
    target = local["target"]
    run_id = uuid.uuid4().hex[:16]
    _run(lambda c: c.execute("INSERT INTO active_runs(run_id,target,started_at,status,stage,sf_scan_id,used_spiderfoot,actor) "
                             "VALUES (?,?,?,?,?,?,?,?)", (run_id, target, _now_run(), "em andamento", "processamento", scan_id, 1, actor)))
    parsed = from_spiderfoot(sf.fetch_raw(scan_id), target)
    findings = enrich(parsed["findings"])
    counts = persist(run_id, target, findings, {"spiderfoot", "banner"})
    counts["stix"] = to_graph(run_id, findings)
    _update_run(run_id, stage="concluída", status="concluída", finished_at=_now(), counts=counts,
                detail=f"Importado do escaneamento {scan_id}")
    sf.audit("processar escaneamento ativo", target, "ok", f"scan {scan_id}; run {run_id}", actor)
    return get_run(run_id)


def status() -> dict[str, Any]:
    cfg = settings()
    sfs = sf.status(check=True)
    return {"allow_active": cfg.spiderfoot_allow_active, "spiderfoot": {k: sfs[k] for k in ("status", "url", "enabled", "not_found_message",
                                                                                              "reachability")},
            "nuclei": nuclei.status(), "tools": pdtools.status(), "window": sf.active_window() or None, "in_window": sf.in_window(),
            "scope": sf.list_scope(), "settings": get_settings(),
            "modules": {"default": sf.ACTIVE_DEFAULT_MODULES, "optional": sf.ACTIVE_OPTIONAL_MODULES},
            "spiderfoot_options_note": ("O /startscan do SpiderFoot 4.0 não aceita opções por módulo: ajuste portas comuns e "
                                        "máximo de threads do sfp_portscan_tcp e a profundidade do sfp_spider nas Configurações do "
                                        "próprio SpiderFoot (recomendado: portas comuns, 10 threads, profundidade 2)."),
            "priority_order": [PRIORITY_LABELS[i] for i in range(1, 8)],
            "pipeline": ["subfinder (passivo)", "dnsx (resolução)", "SpiderFoot ativo (se disponível)", "naabu (portas)",
                         "httpx (web)", "nuclei (validação)", "enriquecimento KEV/EPSS/NVD", "processamento"],
            "impact": ["Varredura de portas TCP e coleta de banners nos hosts do escopo", "Rastreamento limitado dos sites",
                       "nuclei com limite de taxa e sem tags perigosas (dos, intrusive, fuzz, bruteforce, default-login)",
                       "Pode gerar alertas em IDS/EDR/WAF: avise o SOC/NOC antes"]}
