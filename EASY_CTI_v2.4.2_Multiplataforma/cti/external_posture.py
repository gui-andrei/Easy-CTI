"""External Security Posture Management (ESPM).

Descoberta passiva de ativos via Certificate Transparency, análise de DNS e TLS,
CVEs/portas publicamente indexadas no Shodan InternetDB e pontuação própria de
0 a 100. Não executa exploração nem varredura de portas: apenas DNS, handshake
TLS e consultas a índices públicos.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import sqlite3
import ssl
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from time import sleep
from typing import Any
from urllib.parse import quote

import requests

from .config import settings
from .db import init_db

DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
SEVERITY_WEIGHT = {"critical": 15, "high": 8, "medium": 4, "low": 1, "info": 0}
HIGH_RISK_PORTS = {21: "FTP", 23: "Telnet", 445: "SMB", 3389: "RDP", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch"}
_scheduler_lock = threading.Lock()
_scheduler_started = False


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_domain(value: str) -> str:
    value = value.strip().lower().rstrip(".")
    if value.startswith("http://") or value.startswith("https://"):
        from urllib.parse import urlparse
        value = (urlparse(value).hostname or "").lower().rstrip(".")
    if not DOMAIN_RE.fullmatch(value):
        raise ValueError("Informe um domínio público válido, por exemplo empresa.com.br")
    return value


def _schema(conn: sqlite3.Connection) -> None:
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS posture_targets (
      domain TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1,
      provider TEXT NOT NULL DEFAULT 'local', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS posture_scans (
      id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT NOT NULL, started_at TEXT NOT NULL,
      completed_at TEXT NOT NULL, provider TEXT NOT NULL, score INTEGER NOT NULL,
      grade TEXT NOT NULL, asset_count INTEGER NOT NULL, cve_count INTEGER NOT NULL,
      finding_count INTEGER NOT NULL, summary_json TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_posture_scans_domain_time ON posture_scans(domain, completed_at DESC);
    CREATE TABLE IF NOT EXISTS posture_assets (
      id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER NOT NULL, asset TEXT NOT NULL,
      asset_type TEXT NOT NULL, source TEXT NOT NULL, ips_json TEXT NOT NULL, details_json TEXT NOT NULL,
      FOREIGN KEY(scan_id) REFERENCES posture_scans(id)
    );
    CREATE INDEX IF NOT EXISTS idx_posture_assets_scan ON posture_assets(scan_id);
    CREATE TABLE IF NOT EXISTS posture_findings (
      id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER NOT NULL, severity TEXT NOT NULL,
      category TEXT NOT NULL, title TEXT NOT NULL, asset TEXT NOT NULL, detail TEXT NOT NULL,
      remediation TEXT NOT NULL, evidence_json TEXT NOT NULL,
      FOREIGN KEY(scan_id) REFERENCES posture_scans(id)
    );
    CREATE INDEX IF NOT EXISTS idx_posture_findings_scan ON posture_findings(scan_id);
    """)
    # Migração transparente de alvos criados por versões que ofereciam outros
    # provedores. A v2.0.0 passa a usar exclusivamente a metodologia própria.
    conn.execute("UPDATE posture_targets SET provider='local' WHERE provider <> 'local'")


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(init_db(), timeout=15)
    conn.row_factory = sqlite3.Row
    _schema(conn)
    return conn


def add_target(domain: str, provider: str = "local") -> dict[str, Any]:
    domain = normalize_domain(domain)
    provider = _provider(provider)
    now = utcnow()
    with _connect() as conn:
        conn.execute("""INSERT INTO posture_targets(domain,enabled,provider,created_at,updated_at)
                     VALUES (?,1,?,?,?) ON CONFLICT(domain) DO UPDATE SET enabled=1,provider=excluded.provider,updated_at=excluded.updated_at""",
                     (domain, provider, now, now))
        conn.commit()
    return {"domain": domain, "enabled": True, "provider": provider, "updated_at": now}


def remove_target(domain: str) -> dict[str, Any]:
    domain = normalize_domain(domain)
    with _connect() as conn:
        cur = conn.execute("DELETE FROM posture_targets WHERE domain=?", (domain,))
        conn.commit()
    return {"domain": domain, "removed": bool(cur.rowcount)}


def list_targets() -> list[dict[str, Any]]:
    with _connect() as conn:
        rows = conn.execute("""SELECT t.*, s.score AS latest_score, s.grade AS latest_grade,
                            s.completed_at AS last_scan FROM posture_targets t
                            LEFT JOIN posture_scans s ON s.id=(SELECT id FROM posture_scans WHERE domain=t.domain ORDER BY id DESC LIMIT 1)
                            ORDER BY t.domain""").fetchall()
    return [dict(r) for r in rows]


def _provider(value: str) -> str:
    value = (value or "local").strip().lower()
    if value != "local":
        raise ValueError("O External Security Posture usa exclusivamente a pontuação própria (provedor local)")
    return "local"


def _json_get(url: str, *, headers: dict[str, str] | None = None, params: dict[str, Any] | None = None,
              timeout: int | None = None) -> Any:
    response = requests.get(url, headers=headers, params=params, timeout=timeout or settings().request_timeout)
    response.raise_for_status()
    return response.json()


def _discover_assets(domain: str, maximum: int) -> list[dict[str, Any]]:
    names: dict[str, set[str]] = {domain: {"root"}}
    try:
        rows = _json_get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json", "exclude": "expired"},
                         timeout=max(30, settings().request_timeout))
        if isinstance(rows, list):
            for row in rows[:2000]:
                for raw in str(row.get("name_value") or "").splitlines():
                    name = raw.strip().lower().lstrip("*.").rstrip(".")
                    if name == domain or name.endswith("." + domain):
                        try:
                            normalize_domain(name)
                        except ValueError:
                            continue
                        names.setdefault(name, set()).add("certificate_transparency")
    except requests.RequestException:
        pass
    ordered = sorted(names, key=lambda x: (x != domain, x))[:maximum]
    return [{"asset": name, "asset_type": "domain", "source": ",".join(sorted(names[name]))} for name in ordered]


def _resolve_ips(host: str) -> list[str]:
    values: set[str] = set()
    try:
        for family, _, _, _, sockaddr in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM):
            if family not in (socket.AF_INET, socket.AF_INET6):
                continue
            ip = ipaddress.ip_address(sockaddr[0])
            if ip.is_global:
                values.add(str(ip))
    except socket.gaierror:
        pass
    return sorted(values, key=lambda x: (":" in x, x))


def _dns_records(domain: str) -> dict[str, Any]:
    try:
        import dns.resolver
        import dns.exception
    except ImportError as exc:
        raise RuntimeError("Dependência dnspython não instalada") from exc

    try:
        resolver = dns.resolver.Resolver(configure=True)
    except (dns.exception.DNSException, OSError) as exc:
        raise RuntimeError(f"Configuração DNS local inválida: {type(exc).__name__}") from exc
    resolver.timeout = min(4, settings().request_timeout)
    resolver.lifetime = min(8, settings().request_timeout)

    def query(name: str, kind: str) -> list[str]:
        try:
            return sorted({str(r).strip().strip('"') for r in resolver.resolve(name, kind, raise_on_no_answer=False)})
        except dns.exception.DNSException:
            return []

    txt = query(domain, "TXT")
    return {
        "A": query(domain, "A"), "AAAA": query(domain, "AAAA"), "MX": query(domain, "MX"),
        "NS": query(domain, "NS"), "TXT": txt, "CAA": query(domain, "CAA"),
        "DS": query(domain, "DS"), "DMARC": query(f"_dmarc.{domain}", "TXT"),
        "SPF": [x for x in txt if x.lower().startswith("v=spf1")],
    }


def _tls_info(host: str) -> dict[str, Any]:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=min(6, settings().request_timeout)) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                not_after = cert.get("notAfter")
                expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), timezone.utc) if not_after else None
                issuer = ", ".join("=".join(x) for group in cert.get("issuer", ()) for x in group)
                cipher = tls.cipher() or (None, None, None)
                return {"reachable": True, "valid": True, "protocol": tls.version(), "cipher": cipher[0],
                        "expires_at": expires.isoformat() if expires else None,
                        "days_remaining": (expires - datetime.now(timezone.utc)).days if expires else None,
                        "issuer": issuer[:300]}
    except ssl.SSLCertVerificationError as exc:
        return {"reachable": True, "valid": False, "error": f"Certificado inválido: {exc.verify_message}"}
    except (OSError, ssl.SSLError) as exc:
        return {"reachable": False, "valid": None, "error": type(exc).__name__}


def _internetdb(ip: str) -> dict[str, Any]:
    """Dados indexados do IP: Shodan API paga quando configurada (v2.3.0), senão o InternetDB gratuito."""
    from . import shodan_api
    if shodan_api.usable():
        try:
            return shodan_api.host_compact(ip)
        except shodan_api.NotFound:
            return {}
        except (shodan_api.ShodanError, ValueError):
            pass  # cai para o InternetDB gratuito
    if ":" in ip:
        return {}
    try:
        data = _json_get(f"https://internetdb.shodan.io/{quote(ip, safe='')}")
        return data if isinstance(data, dict) else {}
    except requests.RequestException as exc:
        if getattr(getattr(exc, "response", None), "status_code", None) == 404:
            return {}
        return {"error": "unavailable"}


def _finding(severity: str, category: str, title: str, asset: str, detail: str,
             remediation: str, evidence: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"severity": severity, "category": category, "title": title, "asset": asset,
            "detail": detail, "remediation": remediation, "evidence": evidence or {}}


def _grade(score: int) -> str:
    return "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"


def _local_scan(domain: str) -> dict[str, Any]:
    cfg = settings()
    maximum = cfg.posture_max_assets
    assets = _discover_assets(domain, maximum)
    findings: list[dict[str, Any]] = []
    dns_data: dict[str, Any] = {}
    try:
        dns_data = _dns_records(domain)
    except RuntimeError as exc:
        findings.append(_finding("medium", "dns", "Análise DNS indisponível", domain, str(exc),
                                 "Instale as dependências da versão e repita a análise."))
    else:
        checks = [
            ("DMARC",  "high",   "DMARC não publicado", "Publique _dmarc com política gradual e relatórios."),
            ("SPF",    "medium", "SPF não publicado", "Publique um único registro SPF com os remetentes autorizados."),
            ("CAA",    "low",    "CAA não publicado", "Restrinja as autoridades certificadoras autorizadas com CAA."),
            ("DS",     "low",    "DNSSEC não detectado", "Habilite DNSSEC no registrador e publique o registro DS."),
        ]
        for key, severity, title, remediation in checks:
            if not dns_data.get(key):
                findings.append(_finding(severity, "dns", title, domain, f"Nenhum registro {key} foi observado.", remediation))

    def enrich(args: tuple[int, dict[str, Any]]) -> dict[str, Any]:
        index, item = args
        item["ips"] = _resolve_ips(item["asset"])
        item["details"] = {}
        if index < cfg.posture_tls_asset_limit:
            item["details"]["tls"] = _tls_info(item["asset"])
        return item

    workers = min(12, max(1, len(assets)))
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="cti-posture") as pool:
        assets = list(pool.map(enrich, enumerate(assets)))

    ip_cache: dict[str, dict[str, Any]] = {}
    for item in assets:
        tls = item["details"].get("tls") or {}
        if tls:
            if tls.get("reachable") and tls.get("valid") is False:
                findings.append(_finding("high", "tls", "Certificado TLS inválido", item["asset"], tls.get("error", "Falha de validação"),
                                         "Renove ou corrija a cadeia e o nome do certificado TLS.", tls))
            days = tls.get("days_remaining")
            if isinstance(days, int) and days < 0:
                findings.append(_finding("critical", "tls", "Certificado TLS expirado", item["asset"], f"Expirado há {abs(days)} dia(s).",
                                         "Renove o certificado imediatamente e automatize a renovação.", tls))
            elif isinstance(days, int) and days <= 30:
                findings.append(_finding("medium", "tls", "Certificado TLS próximo do vencimento", item["asset"], f"Vence em {days} dia(s).",
                                         "Renove antes do vencimento e configure alertas.", tls))
    unique_ips = sorted({ip for item in assets for ip in item["ips"]})
    with ThreadPoolExecutor(max_workers=min(12, max(1, len(unique_ips))), thread_name_prefix="cti-internetdb") as pool:
        ip_cache = dict(zip(unique_ips, pool.map(_internetdb, unique_ips))) if unique_ips else {}

    cves: set[str] = set()
    risky_ports: dict[str, list[int]] = {}
    for ip, evidence in ip_cache.items():
        ports = [int(p) for p in evidence.get("ports", []) if str(p).isdigit()]
        exposed = sorted(set(ports) & set(HIGH_RISK_PORTS))
        if exposed:
            risky_ports[ip] = exposed
            findings.append(_finding("high", "exposure", "Serviços de alto risco publicamente indexados", ip,
                                     ", ".join(f"{p}/{HIGH_RISK_PORTS[p]}" for p in exposed),
                                     "Valide a necessidade, restrinja por firewall/VPN e confirme a versão do serviço.", {"ports": ports}))
        for cve in evidence.get("vulns", []) or []:
            if re.fullmatch(r"CVE-\d{4}-\d{4,}", str(cve), re.I):
                cves.add(str(cve).upper())
                findings.append(_finding("high", "vulnerability", f"{str(cve).upper()} publicamente associada", ip,
                                         "O Shodan (InternetDB ou API) associa esta CVE ao endereço; indexada — requer validação no ativo.",
                                         "Confirme produto/versão, priorize correção por CVSS/EPSS/KEV e registre falso positivo quando aplicável.",
                                         {"source": (ip_cache.get(ip) or {}).get("source") or "Shodan InternetDB", "ip": ip, "cve": str(cve).upper()}))

    deductions = {
        "dns": min(28, sum(SEVERITY_WEIGHT[f["severity"]] for f in findings if f["category"] == "dns")),
        "tls": min(30, sum(SEVERITY_WEIGHT[f["severity"]] for f in findings if f["category"] == "tls")),
        "exposure": min(20, sum(SEVERITY_WEIGHT[f["severity"]] for f in findings if f["category"] == "exposure")),
        "vulnerabilities": min(35, len(cves) * 3),
        "attack_surface": 3 if len(assets) > 20 else 0,
    }
    score = max(0, 100 - sum(deductions.values()))
    return {"score": score, "assets": assets, "findings": findings, "cves": sorted(cves), "dns": dns_data,
            "internetdb": ip_cache, "score_factors": deductions,
            "methodology": "Pontuação própria: 100 menos deduções limitadas por DNS, TLS, exposição, CVEs e superfície."}


def scan_domain(domain: str, provider: str = "local", save_target: bool = True) -> dict[str, Any]:
    cfg = settings()
    if not cfg.external_lookups:
        raise PermissionError("Consultas externas desativadas. Defina CTI_EXTERNAL_LOOKUPS=true para analisar a postura.")
    domain = normalize_domain(domain)
    provider = _provider(provider)
    started = utcnow()
    if save_target:
        add_target(domain, provider)

    local = _local_scan(domain)
    score = local["score"]
    completed = utcnow()
    summary = {
        "domain": domain, "score": score, "grade": _grade(score),
        "provider": "local", "started_at": started, "completed_at": completed,
        "asset_count": len(local["assets"]), "cve_count": len(local["cves"]), "finding_count": len(local["findings"]),
        "score_factors": local["score_factors"], "methodology": local["methodology"], "dns": local["dns"],
    }
    with _connect() as conn:
        cur = conn.execute("""INSERT INTO posture_scans(domain,started_at,completed_at,provider,score,grade,asset_count,cve_count,finding_count,summary_json)
                          VALUES (?,?,?,?,?,?,?,?,?,?)""",
                           (domain, started, completed, "local", score, summary["grade"], len(local["assets"]),
                            len(local["cves"]), len(local["findings"]), json.dumps(summary, ensure_ascii=False)))
        scan_id = int(cur.lastrowid)
        conn.executemany("""INSERT INTO posture_assets(scan_id,asset,asset_type,source,ips_json,details_json) VALUES (?,?,?,?,?,?)""",
                         [(scan_id, a["asset"], a["asset_type"], a["source"], json.dumps(a["ips"]),
                           json.dumps(a["details"], ensure_ascii=False)) for a in local["assets"]])
        conn.executemany("""INSERT INTO posture_findings(scan_id,severity,category,title,asset,detail,remediation,evidence_json)
                          VALUES (?,?,?,?,?,?,?,?)""",
                         [(scan_id, f["severity"], f["category"], f["title"], f["asset"], f["detail"],
                           f["remediation"], json.dumps(f["evidence"], ensure_ascii=False)) for f in local["findings"]])
        conn.commit()
    return {**summary, "scan_id": scan_id, "assets": local["assets"], "findings": local["findings"], "cves": local["cves"]}


def _scan_row(row: sqlite3.Row) -> dict[str, Any]:
    data = json.loads(row["summary_json"])
    data["scan_id"] = row["id"]
    return data


def latest(domain: str) -> dict[str, Any] | None:
    domain = normalize_domain(domain)
    with _connect() as conn:
        row = conn.execute("SELECT * FROM posture_scans WHERE domain=? ORDER BY id DESC LIMIT 1", (domain,)).fetchone()
    return _scan_row(row) if row else None


def history(domain: str | None = None, days: int = 90, limit: int = 500) -> list[dict[str, Any]]:
    days, limit = max(1, min(3650, int(days))), max(1, min(2000, int(limit)))
    params: list[Any] = [f"-{days} days"]
    where = "completed_at >= strftime('%Y-%m-%dT%H:%M:%S','now', ?)"
    if domain:
        where += " AND domain=?"; params.append(normalize_domain(domain))
    params.append(limit)
    with _connect() as conn:
        rows = conn.execute(f"""SELECT id,domain,completed_at,provider,score,grade,asset_count,cve_count,finding_count
                              FROM posture_scans WHERE {where} ORDER BY completed_at DESC LIMIT ?""", params).fetchall()
    return [dict(r) for r in rows]


def assets(scan_id: int) -> list[dict[str, Any]]:
    with _connect() as conn:
        rows = conn.execute("SELECT asset,asset_type,source,ips_json,details_json FROM posture_assets WHERE scan_id=? ORDER BY asset", (scan_id,)).fetchall()
    return [{"asset": r["asset"], "asset_type": r["asset_type"], "source": r["source"],
             "ips": json.loads(r["ips_json"]), "details": json.loads(r["details_json"])} for r in rows]


def findings(scan_id: int) -> list[dict[str, Any]]:
    with _connect() as conn:
        rows = conn.execute("""SELECT id,severity,category,title,asset,detail,remediation,evidence_json
                              FROM posture_findings WHERE scan_id=?
                              ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END,id""",
                            (scan_id,)).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["evidence"] = json.loads(item.pop("evidence_json"))
        result.append(item)
    return result


def status() -> dict[str, Any]:
    cfg = settings()
    return {"external_lookups": cfg.external_lookups,
            "monitor_interval_minutes": cfg.posture_monitor_interval,
            "max_assets": cfg.posture_max_assets, "tls_asset_limit": cfg.posture_tls_asset_limit,
            "mode": "Pontuação própria baseada em DNS, TLS, exposição, CVEs e superfície externa"}


def run_watchlist() -> dict[str, Any]:
    results = []
    for target in list_targets():
        if not target.get("enabled"):
            continue
        try:
            result = scan_domain(target["domain"], target["provider"], save_target=False)
            results.append({"domain": target["domain"], "ok": True, "score": result["score"], "scan_id": result["scan_id"]})
        except Exception as exc:
            results.append({"domain": target["domain"], "ok": False, "error": f"{type(exc).__name__}: {str(exc)[:180]}"})
    return {"completed_at": utcnow(), "targets": len(results), "results": results}


def start_scheduler() -> bool:
    """Inicia monitor daemon opcional. Intervalo zero (padrão) mantém agendamento externo."""
    global _scheduler_started
    interval = settings().posture_monitor_interval
    if interval <= 0:
        return False
    with _scheduler_lock:
        if _scheduler_started:
            return True
        _scheduler_started = True

    def worker() -> None:
        while True:
            sleep(interval * 60)
            try:
                run_watchlist()
            except Exception:
                pass

    threading.Thread(target=worker, name="cti-posture-monitor", daemon=True).start()
    return True
