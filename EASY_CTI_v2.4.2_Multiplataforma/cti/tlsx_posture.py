"""Postura TLS dos hosts do escopo com o tlsx (ProjectDiscovery, MIT) — v2.4.0, etapa 4. **ATIVO**: conecta nos alvos.

* Mesmas travas do "Varrer domínio autorizado" (``spiderfoot.active_gate``): perfil ativo ligado, alvo no escopo com
  autorização válida, administrador com sessão do cofre, confirmação explícita + nome do alvo digitado, janela.
* Hosts testados: o alvo + hosts do inventário (e de achados TLS anteriores) cobertos pelo escopo com autorização
  válida — conferido host a host; respostas fora do escopo são descartadas.
* Saída JSONL do tlsx (tolerante a linhas inválidas) → **achados de postura** (``active_findings``, evidência ``tlsx``):
  certificado vencido/perto do vencimento, autoassinado, nome divergente, cadeia não confiável, protocolos legados
  (SSL 3.0/TLS 1.0/1.1) e cifras fracas/inseguras. Deduplicação pelo id do achado; histórico novo → persistente →
  corrigido **só nos hosts que responderam** nesta execução.
* Contribuição opcional no score da postura (administrador; **desligada por padrão**).
Opções e campos conferidos na documentação pública do tlsx — **validar com a versão instalada**.
"""
from __future__ import annotations

import json
import re
import threading
import uuid
from datetime import datetime, timezone
from typing import Any

from . import active_findings as af, intstate, pdtools, spiderfoot as sf
from .config import settings
from .db import connection

SCHEMA = """
CREATE TABLE IF NOT EXISTS tls_runs (
 run_id TEXT PRIMARY KEY, target TEXT NOT NULL, started_at TEXT NOT NULL, finished_at TEXT, status TEXT NOT NULL,
 detail TEXT NOT NULL DEFAULT '', actor TEXT, authorization_ref TEXT, hosts_json TEXT NOT NULL DEFAULT '[]',
 counts_json TEXT NOT NULL DEFAULT '{}', command TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS tls_hosts (
 target TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL, ip TEXT, probe_ok INTEGER NOT NULL DEFAULT 0,
 data_json TEXT NOT NULL DEFAULT '{}', last_seen TEXT NOT NULL, last_run TEXT NOT NULL, PRIMARY KEY(target, host, port)
);
"""
DEFAULTS = {"include_in_score": False, "expiry_warn_days": 30, "ports": "443", "enumerate_ciphers": True,
            "score_weights": {"crítico": 10, "alto": 5, "médio": 2}, "score_cap": 20}
LEGACY = {"ssl30": ("SSL 3.0", "crítico"), "ssl3": ("SSL 3.0", "crítico"), "tls10": ("TLS 1.0", "alto"), "tls11": ("TLS 1.1", "alto")}
VERSION_LABEL = {"ssl30": "SSL 3.0", "ssl3": "SSL 3.0", "tls10": "TLS 1.0", "tls11": "TLS 1.1", "tls12": "TLS 1.2", "tls13": "TLS 1.3"}
VALIDATE_NOTE = "Opções e campos JSON do tlsx conferidos na documentação pública — validar com a versão instalada."


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _db(fn):
    with connection() as c:
        c.executescript(SCHEMA)
        return fn(c)


def get_settings() -> dict[str, Any]:
    return intstate.get("tlsx", DEFAULTS)


def save_settings(values: dict[str, Any], actor: str | None = None) -> dict[str, Any]:
    clean: dict[str, Any] = {}
    if "include_in_score" in values:
        clean["include_in_score"] = bool(values["include_in_score"])
    if "enumerate_ciphers" in values:
        clean["enumerate_ciphers"] = bool(values["enumerate_ciphers"])
    if "expiry_warn_days" in values:
        try:
            clean["expiry_warn_days"] = max(1, min(180, int(values["expiry_warn_days"])))
        except (TypeError, ValueError) as exc:
            raise ValueError("Dias de aviso de vencimento inválidos (1 a 180).") from exc
    if "ports" in values:
        ports = str(values["ports"] or "").replace(" ", "")
        if not re.fullmatch(r"\d{1,5}(,\d{1,5}){0,19}", ports) or any(not 0 < int(x) < 65536 for x in ports.split(",")):
            raise ValueError("Portas inválidas (ex.: 443,8443; até 20 portas).")
        clean["ports"] = ports
    intstate.put("tlsx", clean)
    sf.audit("tlsx: configuração", None, "ok", json.dumps(clean, ensure_ascii=False), actor)
    return get_settings()


# ----------------------------------------------------------------------------- comando e parser
def cmd_tlsx(list_file: str, ports: str, enumerate_ciphers: bool = True) -> list[str]:
    c = pdtools.config("tlsx")
    args = ["-l", list_file, "-p", ports, "-json", "-silent", "-nc", "-san", "-cn", "-so", "-tv", "-cipher", "-ex", "-ss", "-mm",
            "-ve", "-c", str(c["concurrency"]), "-timeout", "10", "-retry", "1", "-disable-update-check"]
    if enumerate_ciphers:
        args += ["-ce", "-ct", "insecure,weak"]
    return args


def _days_left(not_after: Any, now: datetime | None = None) -> int | None:
    if not not_after:
        return None
    try:
        dt = datetime.fromisoformat(str(not_after).replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int((dt - (now or datetime.now(timezone.utc))).total_seconds() // 86400)


def _weak_ciphers(rec: dict[str, Any]) -> dict[str, list[str]]:
    out: dict[str, set] = {"weak": set(), "insecure": set()}
    for entry in rec.get("cipher_enum") or []:
        if not isinstance(entry, dict):
            continue
        ciphers = entry.get("ciphers") or {}
        if isinstance(ciphers, dict):
            for k in out:
                out[k].update(str(x)[:80] for x in (ciphers.get(k) or []) if isinstance(x, str))
    return {k: sorted(v)[:20] for k, v in out.items()}


def parse_tlsx(text: str, now: datetime | None = None) -> dict[str, Any]:
    rows, bad = pdtools._lines(text)
    out = []
    for r in rows:
        host = str(r.get("host") or r.get("sni") or "").strip().lower().rstrip(".")
        try:
            port = int(r.get("port") or 443)
        except (TypeError, ValueError):
            bad += 1
            continue
        if not host or not 0 < port < 65536 or not (pdtools.HOST_RE.fullmatch(host) or sf._is_ip(host)):
            bad += 1
            continue
        versions = sorted({str(v).lower() for v in (r.get("version_enum") or []) if isinstance(v, str)} |
                          ({str(r["tls_version"]).lower()} if r.get("tls_version") else set()))
        sans = [str(x).lower()[:200] for x in (r.get("subject_an") or []) if isinstance(x, str)][:50]
        not_after = r.get("not_after")
        out.append({"host": host, "port": port, "ip": str(r.get("ip") or "")[:64],
                    "probe_ok": r.get("probe_status") is not False and not r.get("error"),
                    "error": str(r.get("error") or "")[:200] or None,
                    "tls_version": str(r.get("tls_version") or "").lower() or None, "cipher": str(r.get("cipher") or "")[:120] or None,
                    "versions": versions, "not_before": r.get("not_before"), "not_after": not_after, "days_left": _days_left(not_after, now),
                    "subject_cn": str(r.get("subject_cn") or "")[:200] or None, "issuer_cn": str(r.get("issuer_cn") or "")[:200] or None,
                    "issuer_org": ", ".join(str(x) for x in (r.get("issuer_org") or []) if isinstance(x, str))[:200] or None,
                    "sans": sans, "self_signed": bool(r.get("self_signed")), "mismatched": bool(r.get("mismatched")),
                    "expired": bool(r.get("expired")), "untrusted": bool(r.get("untrusted")), "revoked": bool(r.get("revoked")),
                    "wildcard": bool(r.get("wildcard_certificate")), "weak_ciphers": _weak_ciphers(r),
                    "sha256": str(((r.get("fingerprint_hash") or {}).get("sha256") if isinstance(r.get("fingerprint_hash"), dict) else "") or "")[:64] or None})
    return {"records": out, "invalid_lines": bad}


# ----------------------------------------------------------------------------- registros → achados de postura
def to_findings(records: list[dict[str, Any]], target: str, warn_days: int = 30) -> list[dict[str, Any]]:
    out = []

    def add(rec, key, title, sev, hint, **kw):
        f = af._finding(target, rec["host"], rec["port"], "tls", key, title, "tlsx", ip=rec.get("ip") or None, service="tls",
                        tls_severity=sev, remediation_hint=hint, tls_version=rec.get("tls_version"), not_after=rec.get("not_after"),
                        days_left=rec.get("days_left"), subject_cn=rec.get("subject_cn"), issuer_cn=rec.get("issuer_cn"),
                        sans=rec.get("sans")[:10], **kw)
        out.append(af.prioritize(f))

    for rec in records:
        if not rec["probe_ok"]:
            continue
        where = f"{rec['host']}:{rec['port']}"
        days = rec.get("days_left")
        if rec["expired"] or (days is not None and days < 0):
            add(rec, "expirado", f"Certificado TLS vencido em {where}" + (f" (há {abs(days)} dia(s))" if days is not None else ""), "crítico",
                "Renovar o certificado imediatamente e automatizar a renovação (ACME/gestor de certificados).")
        elif days is not None and days <= warn_days:
            add(rec, "vencimento", f"Certificado TLS vence em {days} dia(s) em {where}", "alto" if days <= 7 else "médio",
                "Renovar antes do vencimento e configurar alerta/renovação automática.")
        if rec["self_signed"]:
            add(rec, "autoassinado", f"Certificado autoassinado em {where}", "alto",
                "Usar certificado emitido por AC confiável (pública ou interna distribuída aos clientes).")
        if rec["mismatched"]:
            add(rec, "nome", f"Nome do host não confere com o certificado em {where}", "alto",
                f"Emitir certificado com {rec['host']} no CN/SAN ou corrigir o virtual host/SNI.")
        if rec["untrusted"] and not rec["self_signed"]:
            add(rec, "cadeia", f"Cadeia do certificado não confiável em {where}", "médio",
                "Instalar a cadeia intermediária completa e conferir a AC emissora.")
        if rec["revoked"]:
            add(rec, "revogado", f"Certificado revogado em {where}", "crítico", "Substituir o certificado revogado imediatamente.")
        legacy = [v for v in rec["versions"] if v in LEGACY]
        if legacy:
            sev = "crítico" if any(LEGACY[v][1] == "crítico" for v in legacy) else "alto"
            labels = ", ".join(sorted({LEGACY[v][0] for v in legacy}))
            add(rec, "protocolo", f"Protocolo legado habilitado ({labels}) em {where}", sev,
                "Desabilitar SSL 3.0/TLS 1.0/TLS 1.1; manter somente TLS 1.2 e TLS 1.3 com cifras AEAD.", legacy_versions=legacy)
        weak = rec["weak_ciphers"]
        if weak["insecure"] or weak["weak"]:
            sev = "alto" if weak["insecure"] else "médio"
            names = (weak["insecure"] + weak["weak"])[:6]
            add(rec, "cifras", f"Cifras {'inseguras' if weak['insecure'] else 'fracas'} aceitas em {where}", sev,
                "Remover cifras inseguras/fracas (RC4, 3DES, CBC com SHA-1, exportação, NULL/anon); preferir ECDHE + AES-GCM/ChaCha20.",
                weak_ciphers=names)
    return out


# ----------------------------------------------------------------------------- execução
def _hosts_for(target: str) -> tuple[list[str], int]:
    """Alvo + hosts do inventário + hosts de achados TLS anteriores — somente os cobertos por autorização válida."""
    cand = {target}
    try:
        cand |= {a["host"] for a in af.inventory(target) if a.get("in_scope")}
    except Exception:  # noqa: BLE001
        pass
    cand |= {r["asset"] for r in af.list_findings(target, evidence="tlsx")}
    ok = sorted(h for h in cand if af._authorized(h))
    return ok[:500], len(cand) - len(ok)


def _update(run_id: str, **kw) -> None:
    for k in ("counts", "hosts"):
        if k in kw:
            kw[k + "_json"] = json.dumps(kw.pop(k), ensure_ascii=False)
    sets = ",".join(f"{k}=?" for k in kw)
    _db(lambda c: c.execute(f"UPDATE tls_runs SET {sets} WHERE run_id=?", list(kw.values()) + [run_id]))


def start(target: str, *, admin_ok: bool, confirm_active: bool, confirm_target: str | None, actor: str | None = None,
          wait: bool = False) -> dict[str, Any]:
    t = sf.normalize_target(target)
    gate = sf.active_gate(t, admin_ok=admin_ok, confirm_active=confirm_active, confirm_target=confirm_target, actor=actor,
                          modules=["tlsx"], action="postura TLS (tlsx)")
    if not pdtools.config("tlsx")["enabled"] or not pdtools.binary("tlsx"):
        raise pdtools.ToolMissing(pdtools.install_help("tlsx") if pdtools.config("tlsx")["enabled"] else
                                  "tlsx desativado (CTI_TLSX_ENABLED=false).")
    run_id = uuid.uuid4().hex[:16]
    _db(lambda c: c.execute("INSERT INTO tls_runs(run_id,target,started_at,status,actor,authorization_ref) VALUES (?,?,?,?,?,?)",
                            (run_id, t, af._now_run(), "em andamento", actor, gate["authorization_ref"])))
    sf.audit("postura TLS (tlsx)", t, "iniciada", f"run {run_id}", actor, gate["authorization_ref"], ["tlsx"])
    if wait:
        _run(run_id, t, actor)
    else:
        threading.Thread(target=_run, args=(run_id, t, actor), daemon=True, name=f"cti-tlsx-{run_id}").start()
    return get_run(run_id)


def _run(run_id: str, target: str, actor: str | None) -> None:
    counts: dict[str, Any] = {"hosts": 0, "fora_escopo": 0, "respondeu": 0, "sem_resposta": 0, "achados": 0}
    try:
        cfg = get_settings()
        hosts, skipped = _hosts_for(target)
        counts.update(hosts=len(hosts), fora_escopo=skipped)
        if not hosts:
            raise pdtools.ToolError("nenhum host autorizado para testar")
        lst = pdtools.write_list(run_id, "tlsx", hosts)
        args = cmd_tlsx(str(lst), cfg["ports"], cfg["enumerate_ciphers"])
        try:
            _c, out, _e = pdtools.run("tlsx", args)
        finally:
            lst.unlink(missing_ok=True)
        parsed = parse_tlsx(out)
        recs = [r for r in parsed["records"] if af._authorized(r["host"]) or (r.get("ip") and af._authorized(r["ip"]) and r["host"] in hosts)]
        counts["fora_escopo"] += len(parsed["records"]) - len(recs)
        probed = {r["host"] for r in recs if r["probe_ok"]}
        counts.update(respondeu=len(probed), sem_resposta=len(set(hosts) - probed), linhas_invalidas=parsed["invalid_lines"])
        findings = to_findings(recs, target, int(cfg["expiry_warn_days"]))
        new_ids: list[str] = []
        counts.update(af.persist(run_id, target, findings, {"tlsx"}, covered_assets=probed, new_out=new_ids))
        counts["achados"] = len(findings)
        now = _now()

        def save_hosts(c):
            for r in recs:
                c.execute("INSERT OR REPLACE INTO tls_hosts(target,host,port,ip,probe_ok,data_json,last_seen,last_run) VALUES (?,?,?,?,?,?,?,?)",
                          (target, r["host"], r["port"], r["ip"], int(r["probe_ok"]), json.dumps(r, ensure_ascii=False), now, run_id))
        _db(save_hosts)
        af.notify_new_critical(target, findings, new_ids)
        _update(run_id, status="concluída", finished_at=_now(), counts=counts, hosts=hosts, command=" ".join(["tlsx"] + args)[:1500],
                detail=f"{len(recs)} serviço(s) TLS; {counts['sem_resposta']} host(s) sem resposta (achados anteriores mantidos)")
        sf.audit("postura TLS (tlsx)", target, "concluída", f"run {run_id}; {json.dumps(counts, ensure_ascii=False)}", actor)
    except (pdtools.ToolMissing, pdtools.ToolError) as exc:
        _update(run_id, status="erro", finished_at=_now(), counts=counts, detail=str(exc)[:1500])
        sf.audit("postura TLS (tlsx)", target, "não executado", str(exc)[:300], actor)
    except Exception as exc:  # noqa: BLE001 - o run registra o erro; o CTI continua funcionando
        _update(run_id, status="erro", finished_at=_now(), counts=counts, detail=f"{type(exc).__name__}: {str(exc)[:300]}")
        sf.audit("postura TLS (tlsx)", target, "erro", f"run {run_id}: {type(exc).__name__}", actor)


def _row(r) -> dict[str, Any]:
    d = dict(r)
    d["counts"] = json.loads(d.pop("counts_json") or "{}")
    d["hosts"] = json.loads(d.pop("hosts_json") or "[]")
    return d


def get_run(run_id: str) -> dict[str, Any]:
    r = _db(lambda c: c.execute("SELECT * FROM tls_runs WHERE run_id=?", (str(run_id)[:64],)).fetchone())
    if not r:
        raise LookupError("Execução do tlsx não encontrada.")
    return _row(r)


def runs(target: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
    sql, args = "SELECT * FROM tls_runs", []
    if target:
        sql += " WHERE target=?"
        args.append(target)
    return _db(lambda c: [_row(r) for r in c.execute(sql + " ORDER BY started_at DESC LIMIT ?", args + [max(1, min(500, int(limit)))])])


def hosts(target: str | None = None) -> list[dict[str, Any]]:
    sql, args = "SELECT target, host, port, probe_ok, data_json, last_seen, last_run FROM tls_hosts", []
    if target:
        sql += " WHERE target=?"
        args.append(target)
    rows = _db(lambda c: c.execute(sql + " ORDER BY target, host, port LIMIT 2000", args).fetchall())
    out = []
    for r in rows:
        d = json.loads(r["data_json"] or "{}")
        d.update(target=r["target"], last_seen=r["last_seen"], last_run=r["last_run"], probe_ok=bool(r["probe_ok"]),
                 days_left=_days_left(d.get("not_after")), versions_label=[VERSION_LABEL.get(v, v) for v in d.get("versions") or []])
        out.append(d)
    return out


def findings(target: str | None = None, status: str | None = None) -> list[dict[str, Any]]:
    return af.list_findings(target, status=status, evidence="tlsx")


def diff(target: str) -> dict[str, Any]:
    done = [r for r in runs(target) if r["status"] == "concluída"]
    if not done:
        return {"target": target, "run": None, "novos": [], "persistentes": [], "corrigidos": []}
    last = done[0]["run_id"]
    rows = findings(target)
    return {"target": target, "run": last, "previous": done[1]["run_id"] if len(done) > 1 else None,
            "novos": [r for r in rows if r["first_run"] == last and r["status"] == "novo"],
            "persistentes": [r for r in rows if r["last_run"] == last and r["status"] == "persistente"],
            "corrigidos": [r for r in rows if r.get("corrected_run") == last]}


def score_adjustment(domain: str | None) -> dict[str, Any]:
    """Desconto opcional no score da postura por achados TLS abertos (observados pelo tlsx). Desligado por padrão."""
    s = get_settings()
    rows = [r for r in findings(domain) if r["status"] != "corrigido"]
    w = s["score_weights"]
    raw = sum(w.get(r["severity"], 0) for r in rows)
    return {"enabled": bool(s["include_in_score"]), "open": len(rows), "deduction": min(int(s["score_cap"]), raw),
            "weights": w, "cap": s["score_cap"]}


def status() -> dict[str, Any]:
    st = pdtools.status()["tlsx"]
    last = runs(None, 1)
    open_rows = [r for r in findings() if r["status"] != "corrigido"]
    return {"tool": st, "settings": get_settings(), "last_run": last[0] if last else None, "open": len(open_rows),
            "by_severity": {k: sum(r["severity"] == k for r in open_rows) for k in ("crítico", "alto", "médio", "baixo")},
            "allow_active": settings().spiderfoot_allow_active, "note": VALIDATE_NOTE,
            "scope": [{"value": r["domain"], "kind": r["kind"]} for r in sf.list_scope() if r["authorization"] == "valida" and r["kind"] != "cidr"],
            "impact": ["Conexões TLS (handshakes) nos hosts autorizados e nas portas configuradas",
                       "Enumeração de versões e cifras gera vários handshakes por porta — pode aparecer em IDS/WAF"]}
