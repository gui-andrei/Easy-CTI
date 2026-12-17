"""asnmap (ProjectDiscovery, MIT) — ASN e faixas CIDR de uma organização/domínio/IP/ASN para **SUGERIR** escopo (v2.4.0).

* Passivo (consulta a base de ASN da ProjectDiscovery). As versões atuais exigem a chave gratuita da ProjectDiscovery
  Cloud (``PDCP_API_KEY``): ela vem do cofre e vai só na variável de ambiente do processo (nunca na linha de comando).
* O resultado são **sugestões**: nada entra no escopo automaticamente. O administrador revisa cada faixa (tamanho,
  dono, país) e só então a adiciona com o registro de autorização (responsável, referência, validade) — o mesmo
  formulário do escopo, com dupla confirmação para faixas grandes.
Opções e campos conferidos na documentação pública do asnmap — **validar com a versão instalada**.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import uuid
from typing import Any

from . import pdtools, spiderfoot as sf
from .config import settings
from .db import connection, utcnow

SECRET = "PDCP_API_KEY"
SCHEMA = """
CREATE TABLE IF NOT EXISTS asn_suggestions (
 id TEXT PRIMARY KEY, query TEXT NOT NULL, query_kind TEXT NOT NULL, asn INTEGER, as_name TEXT, as_country TEXT, cidr TEXT NOT NULL,
 size INTEGER NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, lookup_id TEXT NOT NULL,
 decided_by TEXT, decided_at TEXT, note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS asn_suggestions_asn ON asn_suggestions(asn);
"""
VALIDATE_NOTE = "Opções e campos JSON do asnmap conferidos na documentação pública — validar com a versão instalada."
ORG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .,&_-]{1,79}$")


def _db(fn):
    with connection() as c:
        c.executescript(SCHEMA)
        return fn(c)


def classify(query: str) -> tuple[str, str]:
    q = str(query or "").strip()
    m = re.fullmatch(r"(?i)AS?(\d{1,10})", q)
    if m:
        return "asn", f"AS{int(m.group(1))}"
    try:
        return "ip", ipaddress.ip_address(q.strip("[]")).compressed
    except ValueError:
        pass
    if "." in q and " " not in q:
        return "domain", sf.normalize_domain(q)
    if ORG_RE.fullmatch(q):
        return "org", q
    raise ValueError("Informe um domínio, IP, ASN (ex.: AS64500) ou nome de organização (letras, números, espaço, . , & _ -).")


def cmd_asnmap(kind: str, value: str) -> list[str]:
    flag = {"asn": "-a", "ip": "-i", "domain": "-d", "org": "-org"}[kind]
    return [flag, value, "-json", "-silent"]


def _size(cidr: str) -> int:
    return ipaddress.ip_network(cidr, strict=False).num_addresses


def parse_asnmap(text: str) -> dict[str, Any]:
    rows, bad = pdtools._lines(text)
    out = []
    for r in rows:
        ranges = r.get("as_range") or r.get("as_ranges") or []
        if isinstance(ranges, str):
            ranges = [x.strip() for x in ranges.split(",")]
        asn_raw = str(r.get("as_number") or r.get("asn") or "")
        m = re.search(r"(\d{1,10})", asn_raw)
        asn = int(m.group(1)) if m else None
        good = []
        for c in ranges if isinstance(ranges, list) else []:
            try:
                net = ipaddress.ip_network(str(c).strip(), strict=False)
            except ValueError:
                bad += 1
                continue
            good.append(net.with_prefixlen)
        if not good and asn is None:
            bad += 1
            continue
        out.append({"input": str(r.get("input") or "")[:200], "asn": asn, "as_name": str(r.get("as_name") or "")[:200],
                    "as_country": str(r.get("as_country") or "")[:8], "ranges": sorted(set(good))})
    return {"records": out, "invalid_lines": bad}


def _scope_state(cidr: str) -> str:
    net = ipaddress.ip_network(cidr, strict=False)
    for r in sf.list_scope():
        if r["kind"] == "cidr":
            try:
                other = ipaddress.ip_network(r["domain"])
                if net.version == other.version and net.subnet_of(other):
                    return "no escopo" if r["authorization"] == "valida" else f"no escopo (autorização {r['authorization']})"
            except (TypeError, ValueError):
                continue
        elif r["kind"] == "ip" and net.num_addresses == 1 and str(net.network_address) == r["domain"]:
            return "no escopo"
    return "fora do escopo"


def lookup(query: str, actor: str | None = None) -> dict[str, Any]:
    if not settings().external_lookups:
        raise PermissionError("Consultas externas desativadas (CTI_EXTERNAL_LOOKUPS=false): o asnmap consulta a base de ASN da ProjectDiscovery.")
    kind, value = classify(query)
    from .vault import get_runtime_secret, is_unlocked
    key = get_runtime_secret(SECRET) if is_unlocked() else ""
    if not key:
        raise LookupError("Cadastre a chave da ProjectDiscovery Cloud (PDCP_API_KEY) no cofre e abra o cofre: as versões atuais do "
                          "asnmap exigem essa chave gratuita.")
    try:
        _c, out, err = pdtools.run("asnmap", cmd_asnmap(kind, value), extra_env={"PDCP_API_KEY": key})
    except (pdtools.ToolMissing, pdtools.ToolError) as exc:
        sf.audit("asnmap: sugerir escopo", value, "não executado", str(exc)[:300], actor)
        raise
    parsed = parse_asnmap(out)
    lookup_id = uuid.uuid4().hex[:16]
    now = utcnow()
    items = []

    def save(c):
        for rec in parsed["records"]:
            for cidr in rec["ranges"][:500]:
                sid = hashlib.sha256(f"{rec['asn']}|{cidr}".encode()).hexdigest()[:20]
                cur = c.execute("SELECT status FROM asn_suggestions WHERE id=?", (sid,)).fetchone()
                if cur:
                    c.execute("UPDATE asn_suggestions SET updated_at=?, lookup_id=?, as_name=?, as_country=? WHERE id=?",
                              (now, lookup_id, rec["as_name"], rec["as_country"], sid))
                else:
                    c.execute("INSERT INTO asn_suggestions(id,query,query_kind,asn,as_name,as_country,cidr,size,status,created_at,updated_at,lookup_id) "
                              "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", (sid, value, kind, rec["asn"], rec["as_name"], rec["as_country"], cidr,
                                                                   _size(cidr), "sugerido", now, now, lookup_id))
                items.append(sid)
    _db(save)
    sf.audit("asnmap: sugerir escopo", value, "concluída", f"{len(items)} faixa(s) sugerida(s); nada adicionado ao escopo", actor)
    sugg = [s for s in suggestions() if s["id"] in set(items)]
    return {"lookup_id": lookup_id, "query": value, "kind": kind, "count": len(sugg), "invalid_lines": parsed["invalid_lines"],
            "asns": sorted({s["asn"] for s in sugg if s["asn"] is not None}), "total_addresses": sum(s["size"] for s in sugg),
            "suggestions": sugg, "note": "Sugestões apenas: nada foi adicionado ao escopo. Revise o dono de cada faixa antes de autorizar."}


def _row(r) -> dict[str, Any]:
    d = dict(r)
    net = ipaddress.ip_network(d["cidr"], strict=False)
    d["prefix"] = net.prefixlen
    d["version"] = net.version
    d["scope_state"] = _scope_state(d["cidr"])
    hard, soft = (16, 22) if net.version == 4 else (108, 118)
    d["too_large"] = net.prefixlen < hard
    d["needs_double_confirm"] = hard <= net.prefixlen < soft
    d["asn_label"] = f"AS{d['asn']}" if d.get("asn") is not None else "—"
    return d


def suggestions(status: str | None = None, asn: int | None = None, limit: int = 1000) -> list[dict[str, Any]]:
    sql, args = "SELECT * FROM asn_suggestions WHERE 1=1", []
    if status:
        sql += " AND status=?"
        args.append(status)
    if asn is not None:
        sql += " AND asn=?"
        args.append(int(asn))
    rows = _db(lambda c: [dict(r) for r in c.execute(sql + " ORDER BY asn, cidr LIMIT ?", args + [max(1, min(5000, int(limit)))])])
    return [_row(r) for r in rows]


def ranges_for_asn(asn: int) -> list[str]:
    return [s["cidr"] for s in suggestions(asn=asn)]


def dismiss(sid: str, actor: str | None = None) -> dict[str, Any]:
    n = _db(lambda c: c.execute("UPDATE asn_suggestions SET status='descartado', decided_by=?, decided_at=? WHERE id=? AND status='sugerido'",
                                (actor, utcnow(), str(sid)[:40])).rowcount)
    if not n:
        raise LookupError("Sugestão não encontrada ou já decidida.")
    sf.audit("asnmap: descartar sugestão", sid, "ok", "", actor)
    return {"id": sid, "status": "descartado"}


def accept(sid: str, responsible: str, reference: str, valid_until: str, confirm_large: bool = False, confirm_large_again: bool = False,
           note: str = "", actor: str | None = None) -> dict[str, Any]:
    """Ação EXPLÍCITA do administrador: adiciona a faixa sugerida ao escopo com o registro de autorização."""
    rows = _db(lambda c: c.execute("SELECT * FROM asn_suggestions WHERE id=?", (str(sid)[:40],)).fetchall())
    if not rows:
        raise LookupError("Sugestão não encontrada.")
    s = _row(rows[0])
    if s["status"] == "adicionado":
        raise sf.SpiderFootConflict(f"{s['cidr']} já foi adicionado ao escopo.")
    if not (str(responsible or "").strip() and str(reference or "").strip() and str(valid_until or "").strip()):
        raise ValueError("Registre a autorização: responsável, referência (chamado/contrato) e validade são obrigatórios.")
    label = f"sugerido pelo asnmap ({s['asn_label']} {s['as_name']})".strip()
    out = sf.add_scope(s["cidr"], (note or label)[:300], responsible, reference, valid_until, confirm_large, confirm_large_again, actor)
    _db(lambda c: c.execute("UPDATE asn_suggestions SET status='adicionado', decided_by=?, decided_at=?, note=? WHERE id=?",
                            (actor, utcnow(), label[:300], s["id"])))
    sf.audit("asnmap: faixa adicionada ao escopo pelo administrador", s["cidr"], "ok", f"{s['asn_label']}; referência {reference}", actor, reference)
    return {"id": s["id"], "status": "adicionado", "scope": out}


def status() -> dict[str, Any]:
    from .vault import get_runtime_secret, is_unlocked
    unlocked = is_unlocked()
    all_s = suggestions()
    return {"tool": pdtools.status()["asnmap"], "key_configured": bool(get_runtime_secret(SECRET)) if unlocked else None,
            "vault_unlocked": unlocked, "secret": SECRET, "external_lookups": settings().external_lookups, "note": VALIDATE_NOTE,
            "suggestions": {k: sum(s["status"] == k for s in all_s) for k in ("sugerido", "adicionado", "descartado")},
            "rule": "Somente sugere: o administrador adiciona cada faixa ao escopo com registro de autorização (nunca automático)."}
