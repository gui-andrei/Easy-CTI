"""uncover (ProjectDiscovery, MIT) — consultas PASSIVAS a buscadores de internet (Shodan, Censys, FOFA, ZoomEye, Netlas,
Hunter) — v2.4.0, etapa 4.

* Somente itens do escopo com **autorização válida** (domínio raiz, IP, CIDR) ou um ASN cujas faixas já estejam no
  escopo autorizado (conferido pelas sugestões do asnmap). Resultados fora do escopo são descartados (só contados).
* Chaves **só do cofre**; o CTI grava um ``provider-config.yaml`` temporário (pasta 0700, arquivo 0600 em
  ``data/active``) e o apaga ao terminar — as chaves nunca aparecem na linha de comando nem na lista de processos.
* Cada resultado é rotulado **"visto por <motor>"** — dado indexado por terceiros, **nunca confirmado** (para confirmar,
  use a varredura ativa autorizada).
* Créditos/cota: cada consulta consome créditos do motor (varia por plano). O CTI limita resultados por consulta
  (``CTI_UNCOVER_LIMIT``) e consultas por motor por dia (``CTI_UNCOVER_DAILY_QUERIES``) — contagem local, estimativa.
Sintaxe das consultas e nomes de opções conferidos na documentação pública — **validar com a versão instalada**.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from . import intstate, pdtools, spiderfoot as sf
from .config import settings
from .db import connection, utcnow

# motor → (segredo do cofre, formato, opção de consulta do uncover)
ENGINES = {
    "shodan": ("SHODAN_API_KEY", "chave", "-shodan"),
    "censys": ("UNCOVER_CENSYS_CREDENTIALS", "api_id:api_secret", "-censys"),
    "fofa": ("UNCOVER_FOFA_CREDENTIALS", "e-mail:chave", "-fofa"),
    "zoomeye": ("UNCOVER_ZOOMEYE_API_KEY", "chave", "-zoomeye"),
    "netlas": ("UNCOVER_NETLAS_API_KEY", "chave", "-netlas"),
    "hunter": ("UNCOVER_HUNTER_API_KEY", "chave", "-hunter"),
}
ENGINE_LABEL = {"shodan": "Shodan", "censys": "Censys", "fofa": "FOFA", "zoomeye": "ZoomEye", "netlas": "Netlas", "hunter": "Hunter"}
# sintaxe por motor e tipo de item do escopo (domain/ip/cidr/asn) — validar com cada motor
QUERY = {
    "shodan": {"domain": 'hostname:"{v}"', "ip": "ip:{v}", "cidr": "net:{v}", "asn": "asn:AS{v}"},
    "censys": {"domain": "dns.names: {v}", "ip": "ip: {v}", "cidr": "ip: {v}", "asn": "autonomous_system.asn: {v}"},
    "fofa": {"domain": 'domain="{v}"', "ip": 'ip="{v}"', "cidr": 'ip="{v}"', "asn": 'asn="{v}"'},
    "zoomeye": {"domain": "hostname:{v}", "ip": "ip:{v}", "cidr": "cidr:{v}", "asn": "asn:{v}"},
    "netlas": {"domain": "host:{v}", "ip": "ip:{v}", "cidr": "ip:{v}", "asn": "asn:{v}"},
    "hunter": {"domain": 'domain.suffix="{v}"', "ip": 'ip="{v}"', "cidr": 'ip="{v}"', "asn": 'as.number="{v}"'},
}
SCHEMA = """
CREATE TABLE IF NOT EXISTS uncover_results (
 id TEXT PRIMARY KEY, target TEXT NOT NULL, engine TEXT NOT NULL, ip TEXT, port INTEGER, host TEXT, url TEXT,
 first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, times_seen INTEGER NOT NULL DEFAULT 1, last_search TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS uncover_results_target ON uncover_results(target, engine);
CREATE TABLE IF NOT EXISTS uncover_searches (
 search_id TEXT PRIMARY KEY, target TEXT NOT NULL, engines TEXT NOT NULL, created_at TEXT NOT NULL, actor TEXT, status TEXT NOT NULL,
 detail TEXT NOT NULL DEFAULT '', counts_json TEXT NOT NULL DEFAULT '{}', queries_json TEXT NOT NULL DEFAULT '{}'
);
"""
VALIDATE_NOTE = ("Sintaxe das consultas por motor e opções do uncover conferidas na documentação pública — validar com a versão "
                 "instalada e com o plano de cada motor.")
CREDIT_NOTE = ("Cada consulta consome créditos/cota do motor (varia por plano e por página de resultados). O CTI limita "
               "resultados por consulta e consultas por motor por dia (contagem local, estimativa conservadora).")


def _db(fn):
    with connection() as c:
        c.executescript(SCHEMA)
        return fn(c)


def _int(name: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(os.getenv(name, str(default)))))
    except ValueError:
        return default


def limit() -> int:
    return _int("CTI_UNCOVER_LIMIT", 50, 1, 500)


def daily_limit() -> int:
    return _int("CTI_UNCOVER_DAILY_QUERIES", 20, 1, 1000)


def _secret(engine: str) -> str:
    from .vault import get_runtime_secret, is_unlocked
    return get_runtime_secret(ENGINES[engine][0]) if is_unlocked() else ""


def usage_today() -> dict[str, int]:
    day = datetime.now(timezone.utc).date().isoformat()
    u = intstate.get("uncover", {}).get("usage") or {}
    return {k: int(v) for k, v in (u.get(day) or {}).items()}


def _count_usage(engines: list[str]) -> None:
    day = datetime.now(timezone.utc).date().isoformat()
    u = intstate.get("uncover", {}).get("usage") or {}
    today = {**(u.get(day) or {})}
    for e in engines:
        today[e] = int(today.get(e, 0)) + 1
    intstate.put("uncover", {"usage": {day: today}})


# ----------------------------------------------------------------------------- escopo
def resolve_target(value: str) -> dict[str, Any]:
    """Item do escopo autorizado (domínio/IP/CIDR) ou ASN com faixas no escopo. Lança PermissionError/ValueError."""
    v = str(value or "").strip()
    m = re.fullmatch(r"(?i)AS?(\d{1,10})", v)
    if m:
        asn = int(m.group(1))
        from . import asnmap
        ranges = asnmap.ranges_for_asn(asn)
        covered = [c for c in ranges if _cidr_authorized(c)]
        if not covered:
            raise PermissionError(f"AS{asn}: nenhuma faixa deste ASN está no escopo com autorização válida. Rode o asnmap, revise "
                                  "as sugestões e adicione as faixas ao escopo (com registro de autorização) antes de consultar.")
        return {"kind": "asn", "value": str(asn), "label": f"AS{asn}", "ranges": covered}
    row = sf.scope_match(v)
    if not row:
        raise PermissionError(f"{v} fora do escopo autorizado: o uncover só consulta itens do escopo.")
    state = sf.authorization_state(row)
    if state[0] != "valida":
        raise PermissionError(state[1])
    if sf._is_ip(v.strip("[]")):
        val = sf.normalize_target(v)
        return {"kind": "ip", "value": val, "label": val}
    return {"kind": row["kind"], "value": row["domain"], "label": row["domain"]}  # domínio raiz autorizado ou CIDR


def _cidr_authorized(cidr: str) -> bool:
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    for r in sf.list_scope():
        if r["kind"] == "cidr" and sf.authorization_state(r)[0] == "valida":
            try:
                if net.subnet_of(ipaddress.ip_network(r["domain"])):
                    return True
            except (TypeError, ValueError):
                continue
    return False


def _result_in_scope(host: str, ip: str, scope: dict[str, Any]) -> bool:
    for v in (host, ip):
        if not v:
            continue
        if scope["kind"] == "asn":
            if sf._is_ip(v) and any(ipaddress.ip_address(v) in ipaddress.ip_network(c) for c in scope["ranges"]):
                return True
            continue
        row = sf.scope_match(v)
        if row and sf.authorization_state(row)[0] == "valida":
            return True
    return False


# ----------------------------------------------------------------------------- comando, configuração e parser
def provider_yaml(keys: dict[str, str]) -> str:
    """provider-config.yaml do uncover: ``motor:\\n  - "chave"`` (valores entre aspas JSON = YAML válido)."""
    return "".join(f"{e}:\n  - {json.dumps(k)}\n" for e, k in keys.items() if k)


def build_queries(scope: dict[str, Any], engines: list[str]) -> dict[str, str]:
    return {e: QUERY[e][scope["kind"]].format(v=scope["value"]) for e in engines}


def cmd_uncover(provider_file: str, queries: dict[str, str], max_results: int) -> list[str]:
    args = []
    for engine, q in queries.items():
        args += [ENGINES[engine][2], q]
    return args + ["-pc", provider_file, "-json", "-silent", "-nc", "-l", str(max_results), "-timeout", "30"]


def parse_uncover(text: str) -> dict[str, Any]:
    rows, bad = pdtools._lines(text)
    out = []
    for r in rows:
        engine = str(r.get("source") or r.get("engine") or "").strip().lower()
        ip = str(r.get("ip") or "").strip()
        host = str(r.get("host") or "").strip().lower().rstrip(".")
        try:
            port = int(r.get("port")) if r.get("port") not in (None, "") else None
        except (TypeError, ValueError):
            port = None
        if ip and not sf._is_ip(ip):
            ip = ""
        if host and not (pdtools.HOST_RE.fullmatch(host) or sf._is_ip(host)):
            host = ""
        if not (ip or host) or (port is not None and not 0 < port < 65536):
            bad += 1
            continue
        url = str(r.get("url") or "")[:300]
        if url and not url.startswith(("http://", "https://")):
            url = ""
        out.append({"engine": engine or "desconhecido", "ip": ip, "port": port, "host": host, "url": url})
    return {"results": out, "invalid_lines": bad}


# ----------------------------------------------------------------------------- busca
def search(target: str, engines: list[str] | None = None, max_results: int | None = None, actor: str | None = None) -> dict[str, Any]:
    if not settings().external_lookups:
        raise PermissionError("Consultas externas desativadas (CTI_EXTERNAL_LOOKUPS=false): o uncover consultaria buscadores de terceiros.")
    scope = resolve_target(target)
    chosen = [e for e in (engines or list(ENGINES)) if e in ENGINES]
    if not chosen:
        raise ValueError("Escolha pelo menos um motor válido (shodan, censys, fofa, zoomeye, netlas, hunter).")
    keys = {e: _secret(e) for e in chosen}
    missing = [e for e in chosen if not keys[e]]
    usable = [e for e in chosen if keys[e]]
    used = usage_today()
    over = [e for e in usable if used.get(e, 0) >= daily_limit()]
    usable = [e for e in usable if e not in over]
    if not usable:
        why = []
        if missing:
            why.append("sem chave no cofre (ou cofre bloqueado): " + ", ".join(f"{e} ({ENGINES[e][0]})" for e in missing))
        if over:
            why.append("limite diário local atingido: " + ", ".join(over))
        raise LookupError("Nenhum motor disponível — " + "; ".join(why) + ".")
    n = max(1, min(500, int(max_results or limit())))
    queries = build_queries(scope, usable)
    search_id = uuid.uuid4().hex[:16]
    with pdtools.private_files(search_id, {"provider-config.yaml": provider_yaml({e: keys[e] for e in usable})}) as files:
        args = cmd_uncover(files["provider-config.yaml"], queries, n)
        _count_usage(usable)
        try:
            _code, out, err = pdtools.run("uncover", args)
        except (pdtools.ToolMissing, pdtools.ToolError) as exc:
            sf.audit("uncover: consulta passiva", scope["label"], "não executado", str(exc)[:300], actor)
            raise
    parsed = parse_uncover(out)
    kept, dropped = [], 0
    for r in parsed["results"]:
        if _result_in_scope(r["host"], r["ip"], scope):
            kept.append(r)
        else:
            dropped += 1
    now = utcnow()
    new = 0

    def save(c):
        nonlocal new
        for r in kept:
            rid = hashlib.sha256(f"{scope['label']}|{r['engine']}|{r['ip']}|{r['port']}|{r['host']}".lower().encode()).hexdigest()[:24]
            cur = c.execute("SELECT 1 FROM uncover_results WHERE id=?", (rid,)).fetchone()
            if cur:
                c.execute("UPDATE uncover_results SET last_seen=?, times_seen=times_seen+1, last_search=?, url=COALESCE(NULLIF(?,''),url) WHERE id=?",
                          (now, search_id, r["url"], rid))
            else:
                new += 1
                c.execute("INSERT INTO uncover_results(id,target,engine,ip,port,host,url,first_seen,last_seen,last_search) VALUES (?,?,?,?,?,?,?,?,?,?)",
                          (rid, scope["label"], r["engine"], r["ip"], r["port"], r["host"], r["url"], now, now, search_id))
        counts = {"resultados": len(parsed["results"]), "no_escopo": len(kept), "novos": new, "fora_escopo_descartados": dropped,
                  "linhas_invalidas": parsed["invalid_lines"], "por_motor": {e: sum(r["engine"] == e for r in kept) for e in usable}}
        c.execute("INSERT INTO uncover_searches(search_id,target,engines,created_at,actor,status,detail,counts_json,queries_json) VALUES (?,?,?,?,?,?,?,?,?)",
                  (search_id, scope["label"], ",".join(usable), now, actor, "concluída",
                   "; ".join(x for x in (f"sem chave: {', '.join(missing)}" if missing else "", f"limite diário: {', '.join(over)}" if over else "") if x),
                   json.dumps(counts, ensure_ascii=False), json.dumps(queries, ensure_ascii=False)))
        return counts
    counts = _db(save)
    sf.audit("uncover: consulta passiva", scope["label"], "concluída", f"busca {search_id}; motores {','.join(usable)}; "
             f"{counts['no_escopo']} no escopo, {dropped} fora do escopo descartados", actor)
    return {"search_id": search_id, "target": scope["label"], "kind": scope["kind"], "engines": usable, "skipped_no_key": missing,
            "skipped_quota": over, "queries": queries, "counts": counts, "limit": n, "credit_note": CREDIT_NOTE,
            "results": results(scope["label"], search_id=search_id)}


def _label(r: dict[str, Any]) -> dict[str, Any]:
    r["seen_by"] = f"visto por {ENGINE_LABEL.get(r['engine'], r['engine'])}"
    r["confirmed"] = False
    r["evidence_label"] = r["seen_by"] + " — não confirmado (dado indexado por terceiros)"
    return r


def results(target: str | None = None, engine: str | None = None, search_id: str | None = None, limit_rows: int = 500) -> list[dict[str, Any]]:
    sql, args = "SELECT * FROM uncover_results WHERE 1=1", []
    for col, val in (("target", target), ("engine", engine), ("last_search", search_id)):
        if val:
            sql += f" AND {col}=?"
            args.append(val)
    return _db(lambda c: [_label(dict(r)) for r in c.execute(sql + " ORDER BY last_seen DESC, ip, port LIMIT ?",
                                                             args + [max(1, min(5000, int(limit_rows)))])])


def searches(limit_rows: int = 30) -> list[dict[str, Any]]:
    rows = _db(lambda c: [dict(r) for r in c.execute("SELECT * FROM uncover_searches ORDER BY created_at DESC LIMIT ?", (int(limit_rows),))])
    for r in rows:
        r["counts"] = json.loads(r.pop("counts_json") or "{}")
        r["queries"] = json.loads(r.pop("queries_json") or "{}")
    return rows


def status() -> dict[str, Any]:
    from .vault import is_unlocked
    unlocked = is_unlocked()
    used = usage_today()
    eng = {e: {"label": ENGINE_LABEL[e], "secret": s, "format": fmt, "configured": bool(unlocked and _secret(e)) if unlocked else None,
               "used_today": used.get(e, 0)} for e, (s, fmt, _flag) in ENGINES.items()}
    scope = [{"value": r["domain"], "kind": r["kind"], "authorization": r["authorization"]} for r in sf.list_scope()]
    return {"tool": pdtools.status()["uncover"], "engines": eng, "vault_unlocked": unlocked, "limit": limit(), "daily_limit": daily_limit(),
            "external_lookups": settings().external_lookups, "credit_note": CREDIT_NOTE, "note": VALIDATE_NOTE,
            "scope": [s for s in scope if s["authorization"] == "valida"], "searches": searches(10)}
