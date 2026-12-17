"""Índices do CTI no Elasticsearch/OpenSearch (v2.4.0): um índice por tipo, mapeamento EXPLÍCITO, modelos de índice,
aliases de leitura/escrita e ciclo de vida (ILM no Elasticsearch, ISM no OpenSearch).

Cada tabela de inteligência do SQLite vira um tipo (``SPECS``). O documento tem:

* campos mapeados explicitamente (``keyword`` × ``text``, datas, ``ip`` para IPs, ``nested`` para referências externas
  e portas), todos com ``ignore_malformed`` onde um valor inesperado não pode derrubar a indexação;
* ``doc_id`` (cópia do ``_id``, ordenável), ``table``, ``synced_at``, ``title``, ``search_text`` (busca global) e
  ``keywords`` (valores exatos: IOC, IP, CVE, hashes);
* ``data`` com o restante da linha (JSONs já decodificados), guardado no ``_source`` mas **não indexado**
  (``enabled: false``) — evita explosão de mapeamento.

``_id`` determinístico: id STIX para objetos/relações, chave primária da tabela ou SHA-256 da chave composta —
reimportar nunca duplica.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Callable

KW = {"type": "keyword", "ignore_above": 1024}
TEXT = {"type": "text", "analyzer": "cti_text"}
TEXT_KW = {"type": "text", "analyzer": "cti_text", "fields": {"raw": {"type": "keyword", "ignore_above": 512}}}
DATE = {"type": "date", "format": "strict_date_optional_time||epoch_millis||yyyy-MM-dd", "ignore_malformed": True}
IP = {"type": "ip", "ignore_malformed": True}
INT = {"type": "integer", "ignore_malformed": True}
LONG = {"type": "long", "ignore_malformed": True}
FLOAT = {"type": "float", "ignore_malformed": True}
BOOL = {"type": "boolean"}
EXTREF = {"type": "nested", "properties": {"source_name": KW, "external_id": KW, "url": KW}}

COMMON = {"doc_id": KW, "table": KW, "synced_at": DATE, "title": TEXT_KW, "search_text": TEXT, "keywords": KW,
          "tlp": KW, "checksum": KW, "data": {"type": "object", "enabled": False}}

ANALYSIS = {"analyzer": {"cti_text": {"type": "custom", "tokenizer": "standard", "filter": ["lowercase", "asciifolding"]}}}


def _j(v: Any) -> Any:
    if isinstance(v, (bytes, bytearray)):
        return None
    if isinstance(v, str) and v[:1] in "[{":
        try:
            return json.loads(v)
        except ValueError:
            return v
    return v


def _s(v: Any, n: int = 2000) -> str:
    if v is None:
        return ""
    if isinstance(v, (dict, list)):
        v = json.dumps(v, ensure_ascii=False)
    return str(v)[:n]


def _list(v: Any) -> list:
    if v is None or v == "":
        return []
    return v if isinstance(v, list) else [v]


def _bool(v: Any) -> bool:
    return bool(int(v)) if isinstance(v, (int, float)) or (isinstance(v, str) and v.isdigit()) else bool(v)


def _ext(refs: Any) -> list[dict[str, Any]]:
    out = []
    for r in _list(refs)[:50]:
        if isinstance(r, dict):
            out.append({k: _s(r.get(k), 500) for k in ("source_name", "external_id", "url") if r.get(k)})
    return out


@dataclass
class Spec:
    table: str
    type: str                     # sufixo do índice (cti-<type>)
    key: tuple[str, ...]          # colunas da chave (gatilhos e _id)
    fields: dict[str, Any]        # mapeamento explícito além do COMMON
    build: Callable[[dict[str, Any]], dict[str, Any]]
    lifecycle: str | None = None  # None (índice estático com alias) | "raw" | "news" (rollover + ILM/ISM)
    date_field: str | None = None  # campo de data usado na retenção/migração
    stix_id: bool = False          # _id = id STIX (chave única)
    audit: bool = False            # espelho somente-inclusão (op_type=create)
    derived: list[Callable[[dict[str, Any]], list[tuple[str, str, dict[str, Any]]]]] = field(default_factory=list)
    area: str = ""                 # área do dashboard para "abrir"
    label: str = ""


def doc_id(spec: Spec, key_values: list[Any]) -> str:
    if len(spec.key) == 1:
        raw = str(key_values[0])
        if spec.audit:
            return f"{spec.table}:{raw}"
        if len(raw) <= 400:
            return raw
    joined = "\x1f".join("" if v is None else str(v) for v in key_values)
    return spec.table + ":" + hashlib.sha256(joined.encode("utf-8")).hexdigest()[:40]


def checksum(doc: dict[str, Any]) -> str:
    clean = {k: v for k, v in doc.items() if k not in ("synced_at", "checksum")}
    return hashlib.sha256(json.dumps(clean, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")).hexdigest()


def _rest(row: dict[str, Any], used: set[str]) -> dict[str, Any]:
    out = {}
    for k, v in row.items():
        if k in used:
            continue
        out[k[:-5] if k.endswith("_json") else k] = _j(v)
    return out


def _pick(row: dict[str, Any], cols: dict[str, str]) -> dict[str, Any]:
    """cols: coluna → tipo de conversão (s=texto, i=int, f=float, b=bool, d=data)."""
    out = {}
    for c, kind in cols.items():
        v = row.get(c)
        if v is None or v == "":
            continue
        try:
            out[c] = {"s": lambda x: _s(x, 4000), "i": int, "f": float, "b": _bool, "d": str}[kind](v)
        except (TypeError, ValueError):
            continue
    return out


def _search(*parts: Any) -> str:
    return " ".join(_s(p, 4000) for p in parts if p not in (None, "", [], {}))[:20000]


# ----------------------------------------------------------------------------- construtores por tabela
def _kb_object(r):
    data = _j(r.get("data_json")) or {}
    data = data if isinstance(data, dict) else {}
    value = data.get("value") or ""
    hashes = data.get("hashes") or {}
    kws = [r["id"], r.get("name"), value] + list(hashes.values() if isinstance(hashes, dict) else []) + _list(data.get("aliases"))
    doc = {**_pick(r, {"id": "s", "type": "s", "name": "s", "name_key": "s", "created": "d", "modified": "d", "confidence": "i",
                       "tlp": "s", "created_by_ref": "s", "first_seen": "d", "last_seen": "d", "origin": "s"}),
           "aliases": [_s(a, 300) for a in _list(data.get("aliases"))[:100]], "labels": [_s(x, 200) for x in _list(data.get("labels"))[:50]],
           "description": _s(data.get("description"), 8000), "value": _s(value, 2000),
           "external_references": _ext(data.get("external_references")),
           "title": r.get("name"), "keywords": [str(k)[:1000] for k in kws if k],
           "search_text": _search(r.get("name"), value, " ".join(map(str, _list(data.get("aliases")))), data.get("description"),
                                  " ".join(map(str, hashes.values())) if isinstance(hashes, dict) else "", r.get("type")),
           "data": {"stix": data}}
    if r.get("type") in ("ipv4-addr", "ipv6-addr") and value:
        doc["value_ip"] = value
    return doc


def _kb_rel(r):
    data = _j(r.get("data_json")) or {}
    data = data if isinstance(data, dict) else {}
    return {**_pick(r, {"id": "s", "type": "s", "relationship_type": "s", "source_ref": "s", "target_ref": "s", "created": "d",
                        "modified": "d", "confidence": "i", "tlp": "s", "first_seen": "d", "last_seen": "d", "unverified": "b",
                        "origin": "s"}),
            "description": _s(data.get("description"), 4000), "external_references": _ext(data.get("external_references")),
            "title": f"{r.get('source_ref')} {r.get('relationship_type')} {r.get('target_ref')}",
            "keywords": [r.get("source_ref"), r.get("target_ref"), r.get("id")], "data": {"stix": data}}


def _kb_ref(r):
    return {**_pick(r, {"report_id": "s", "ref_id": "s", "confidence": "i", "evidence": "s", "added_at": "d"}),
            "title": f"{r.get('report_id')} → {r.get('ref_id')}", "keywords": [r.get("report_id"), r.get("ref_id")]}


def _kb_alias(r):
    return {"alias": r.get("alias"), "object_id": r.get("object_id"), "keywords": [r.get("alias"), r.get("object_id")],
            "title": r.get("alias")}


def _investigation(r):
    ev = _j(r.get("evidence_json"))
    doc = {**_pick(r, {"id": "i", "created_at": "d", "indicator": "s", "indicator_type": "s", "score": "i", "verdict": "s", "summary": "s"}),
           "title": f"{r.get('indicator_type')} {r.get('indicator')}", "keywords": [r.get("indicator")],
           "search_text": _search(r.get("indicator"), r.get("summary"), r.get("verdict")),
           "sources_ok": sorted(k for k, v in (ev or {}).items() if isinstance(v, dict) and v.get("status") == "ok") if isinstance(ev, dict) else [],
           "data": {"evidence": ev}}
    if r.get("indicator_type") in ("ipv4", "ipv6"):
        doc["indicator_ip"] = r.get("indicator")
    return doc


def _active_finding(r):
    data = _j(r.get("data_json")) or {}
    data = data if isinstance(data, dict) else {}
    doc = {**_pick(r, {"id": "s", "target": "s", "asset": "s", "ip": "s", "port": "i", "service": "s", "product": "s", "version": "s",
                       "kind": "s", "cve": "s", "title": "s", "evidence": "s", "template_id": "s", "matched_at": "d", "cvss": "f",
                       "epss": "f", "epss_percentile": "f", "kev": "b", "kev_due": "d", "ransomware": "b", "priority": "i",
                       "severity": "s", "recommendation": "s", "status": "s", "validated": "b", "first_seen": "d", "last_seen": "d",
                       "first_run": "s", "last_run": "s"}),
           "exploit_public": bool(data.get("exploit_public")), "sources": [_s(x, 50) for x in _list(data.get("sources"))],
           "keywords": [r.get("asset"), r.get("ip"), r.get("cve"), r.get("template_id")],
           "search_text": _search(r.get("title"), r.get("asset"), r.get("cve"), r.get("product"), r.get("recommendation")),
           "data": {"extra": {k: v for k, v in data.items() if k not in ("raw", "extracted_results", "request", "response")}}}
    return doc


def _raw_from_active(r, max_chars):
    data = _j(r.get("data_json")) or {}
    if not isinstance(data, dict):
        return []
    raw = {k: data.get(k) for k in ("raw", "banner", "extracted_results", "matcher_name", "matched_line", "description", "evidence_text",
                                    "http", "tls") if data.get(k)}
    if not raw:
        return []
    text = json.dumps(raw, ensure_ascii=False, default=str)
    return [("raw-evidence", f"active_findings:{r['id']}", {
        "source_table": "active_findings", "ref_id": r["id"], "target": r.get("target"), "asset": r.get("asset"),
        "ip": r.get("ip") or None, "captured_at": r.get("last_seen"), "evidence_text": text[:max_chars],
        "trimmed": len(text) > max_chars, "title": f"Evidência bruta — {r.get('title')}",
        "keywords": [r.get("asset"), r.get("ip"), r.get("cve")], "search_text": text[:max_chars]})]


def _active_run(r):
    return {**_pick(r, {"run_id": "s", "target": "s", "started_at": "d", "finished_at": "d", "status": "s", "stage": "s", "detail": "s",
                        "used_spiderfoot": "b", "used_nuclei": "b", "actor": "s", "authorization_ref": "s"}),
            "title": f"Varredura {r.get('target')} ({r.get('status')})", "keywords": [r.get("target"), r.get("run_id")],
            "data": {"counts": _j(r.get("counts_json"))}}


def _active_run_finding(r):
    return {"run_id": r.get("run_id"), "finding_id": r.get("finding_id"), "keywords": [r.get("run_id"), r.get("finding_id")]}


def _active_asset(r):
    ports = []
    for p in _list(_j(r.get("ports_json")))[:500]:
        if isinstance(p, dict):
            ports.append({k: p.get(k) for k in ("port", "protocol", "service") if p.get(k) is not None})
        elif isinstance(p, int) or (isinstance(p, str) and p.isdigit()):
            ports.append({"port": int(p)})
    ips = [str(i) for i in _list(_j(r.get("ips_json")))[:100]]
    return {**_pick(r, {"target": "s", "host": "s", "in_scope": "b", "takeover": "s", "first_seen": "d", "last_seen": "d", "last_run": "s"}),
            "ips": ips, "cnames": [str(c)[:500] for c in _list(_j(r.get("cnames_json")))[:50]], "ports": ports,
            "title": r.get("host"), "keywords": [r.get("host")] + ips, "search_text": _search(r.get("host"), " ".join(ips)),
            "data": {"http": _j(r.get("http_json")), "sources": _j(r.get("sources_json"))}}


def _posture_scan(r):
    return {**_pick(r, {"id": "i", "domain": "s", "started_at": "d", "completed_at": "d", "provider": "s", "score": "i", "grade": "s",
                        "asset_count": "i", "cve_count": "i", "finding_count": "i"}),
            "title": f"Postura {r.get('domain')} — nota {r.get('grade')}", "keywords": [r.get("domain")],
            "data": {"summary": _j(r.get("summary_json"))}}


def _posture_asset(r):
    ips = [str(i) for i in _list(_j(r.get("ips_json")))[:100]]
    return {**_pick(r, {"id": "i", "scan_id": "i", "asset": "s", "asset_type": "s", "source": "s"}), "ips": ips,
            "title": r.get("asset"), "keywords": [r.get("asset")] + ips, "data": {"details": _j(r.get("details_json"))}}


def _posture_finding(r):
    return {**_pick(r, {"id": "i", "scan_id": "i", "severity": "s", "category": "s", "title": "s", "asset": "s", "detail": "s",
                        "remediation": "s"}),
            "keywords": [r.get("asset")], "search_text": _search(r.get("title"), r.get("asset"), r.get("detail"), r.get("remediation"))}


def _raw_from_posture(r, max_chars):
    ev = _j(r.get("evidence_json"))
    if not ev:
        return []
    text = json.dumps(ev, ensure_ascii=False, default=str)
    return [("raw-evidence", f"posture_findings:{r['id']}", {
        "source_table": "posture_findings", "ref_id": str(r["id"]), "asset": r.get("asset"), "evidence_text": text[:max_chars],
        "trimmed": len(text) > max_chars, "title": f"Evidência — {r.get('title')}", "keywords": [r.get("asset")],
        "search_text": text[:max_chars]})]


def _sf_scan(r):
    return {**_pick(r, {"scan_id": "s", "name": "s", "target": "s", "term": "s", "profile": "s", "status": "s", "origin": "s",
                        "created_at": "d", "updated_at": "d", "imported_at": "d"}),
            "title": f"SpiderFoot {r.get('target')} ({r.get('profile')})", "keywords": [r.get("target"), r.get("scan_id")],
            "data": {"modules": _j(r.get("modules_json")), "summary": _j(r.get("summary_json"))}}


def _sf_finding(r):
    return {**_pick(r, {"id": "s", "type": "s", "content": "s", "classification": "s", "confidence": "i", "target": "s",
                        "first_seen": "d", "last_seen": "d", "first_scan_id": "s", "last_scan_id": "s"}),
            "title": f"{r.get('type')}: {_s(r.get('content'), 200)}", "keywords": [_s(r.get("content"), 1000), r.get("target")],
            "search_text": _search(r.get("type"), r.get("content"), r.get("target")),
            "data": {"data": _j(r.get("data_json")), "imported": _j(r.get("imported_json"))}}


def _sf_scan_finding(r):
    return {"scan_id": r.get("scan_id"), "finding_id": r.get("finding_id"), "keywords": [r.get("scan_id"), r.get("finding_id")]}


def _shodan(r):
    payload = _j(r.get("payload_json"))
    doc = {**_pick(r, {"key": "s", "kind": "s", "subject": "s", "fetched_at": "d", "score": "f", "exploit_count": "i"}),
           "sources": [_s(x, 60) for x in _list(_j(r.get("sources_json")))], "title": f"Shodan {r.get('kind')} {r.get('subject')}",
           "keywords": [r.get("subject")], "search_text": _search(r.get("kind"), r.get("subject")),
           "data": {"payload": payload}}
    if r.get("kind") in ("honeyscore", "host") and r.get("subject"):
        doc["ip"] = r.get("subject")
    if isinstance(payload, dict) and r.get("kind") == "exploits":
        doc["search_text"] = _search(doc["search_text"], " ".join(_s(e.get("description"), 300) for e in payload.get("exploits") or []
                                                                  if isinstance(e, dict)))
    return doc


def _news(r):
    d = _j(r.get("data_json")) or {}
    d = d if isinstance(d, dict) else {}
    return {**_pick(r, {"id": "s", "term": "s", "first_seen": "d", "published": "d", "severity": "s"}),
            "source": _s(d.get("source") or d.get("outlet"), 200), "url": _s(d.get("link"), 2000),
            "title": _s(d.get("title"), 1000), "summary": _s(d.get("summary"), 4000), "keywords": [r.get("term")],
            "search_text": _search(d.get("title"), d.get("summary"), d.get("source") or d.get("outlet"), r.get("term")),
            "data": {"article": d}}


def _social(r):
    d = _j(r.get("data_json")) or {}
    d = d if isinstance(d, dict) else {}
    return {**_pick(r, {"id": "s", "term": "s", "kind": "s", "platform": "s", "first_seen": "d", "severity": "s"}),
            "url": _s(d.get("link"), 2000), "title": _s(d.get("name") or d.get("handle") or d.get("title"), 500),
            "text": _s(d.get("text"), 4000), "keywords": [r.get("term"), _s(d.get("handle"), 200)],
            "search_text": _search(d.get("handle"), d.get("name"), d.get("text"), r.get("platform"), r.get("term")),
            "data": {"item": d}}


def _underground(r):
    d = _j(r.get("data_json")) or {}
    d = d if isinstance(d, dict) else {}
    return {**_pick(r, {"id": "s", "term": "s", "source": "s", "first_seen": "d", "severity": "s"}),
            "url": _s(d.get("link") or d.get("url"), 2000), "title": _s(d.get("title") or d.get("name"), 1000),
            "keywords": [r.get("term")], "search_text": _search(d.get("title"), d.get("name"), d.get("snippet") or d.get("summary"),
                                                               d.get("text"), r.get("source"), r.get("term")),
            "data": {"item": d}}


def _yara(r):
    iocs = _list(_j(r.get("iocs_json")))
    return {**_pick(r, {"id": "i", "name": "s", "rule_text": "s", "created_at": "d", "updated_at": "d", "author": "s",
                        "source_kind": "s", "source_ref": "s", "tlp": "s", "indicator_id": "s", "report_id": "s"}),
            "iocs": [str(i.get("value") if isinstance(i, dict) else i)[:1000] for i in iocs[:500]],
            "title": r.get("name"), "keywords": [r.get("name"), r.get("source_ref"), r.get("indicator_id")],
            "search_text": _search(r.get("name"), r.get("source_ref"), r.get("rule_text")),
            "data": {"validation": _j(r.get("validation_json"))}}


def _audit(table):
    def build(r):
        detail = {k: v for k, v in r.items() if k not in ("id", "created_at")}
        return {"source_table": table, "created_at": r.get("created_at"),
                "event": _s(r.get("event") or r.get("action"), 120), "actor": _s(r.get("username") or r.get("actor") or r.get("client"), 200),
                "outcome": _s(r.get("outcome"), 60), "title": f"{table}: {r.get('event') or r.get('action')}",
                "data": {"row": detail}}
    return build


AUDIT_FIELDS = {"source_table": KW, "created_at": DATE, "event": KW, "actor": KW, "outcome": KW}

SPECS: dict[str, Spec] = {}


def _add(spec: Spec) -> None:
    SPECS[spec.table] = spec


_add(Spec("kb_objects", "kb-objects", ("id",), {
    "id": KW, "type": KW, "name": TEXT_KW, "name_key": KW, "created": DATE, "modified": DATE, "confidence": INT, "created_by_ref": KW,
    "first_seen": DATE, "last_seen": DATE, "origin": KW, "aliases": KW, "labels": KW, "description": TEXT, "value": KW,
    "value_ip": IP, "external_references": EXTREF}, _kb_object, stix_id=True, area="graph", label="Objeto STIX"))
_add(Spec("kb_relationships", "kb-relationships", ("id",), {
    "id": KW, "type": KW, "relationship_type": KW, "source_ref": KW, "target_ref": KW, "created": DATE, "modified": DATE,
    "confidence": INT, "first_seen": DATE, "last_seen": DATE, "unverified": BOOL, "origin": KW, "description": TEXT,
    "external_references": EXTREF}, _kb_rel, stix_id=True, area="graph", label="Relação STIX"))
_add(Spec("kb_report_refs", "kb-provenance", ("report_id", "ref_id"), {
    "report_id": KW, "ref_id": KW, "confidence": INT, "evidence": TEXT, "added_at": DATE}, _kb_ref, area="graph", label="Proveniência"))
_add(Spec("kb_aliases", "kb-aliases", ("alias", "object_id"), {"alias": KW, "object_id": KW}, _kb_alias, area="graph", label="Alias"))
_add(Spec("investigations", "investigations", ("id",), {
    "id": LONG, "created_at": DATE, "indicator": KW, "indicator_type": KW, "indicator_ip": IP, "score": INT, "verdict": KW,
    "summary": TEXT, "sources_ok": KW}, _investigation, date_field="created_at", area="history", label="Investigação"))
_add(Spec("active_findings", "active-findings", ("id",), {
    "id": KW, "target": KW, "asset": KW, "ip": IP, "port": INT, "service": KW, "product": KW, "version": KW, "kind": KW, "cve": KW,
    "evidence": KW, "template_id": KW, "matched_at": DATE, "cvss": FLOAT, "epss": FLOAT, "epss_percentile": FLOAT, "kev": BOOL,
    "kev_due": DATE, "ransomware": BOOL, "priority": INT, "severity": KW, "recommendation": TEXT, "status": KW, "validated": BOOL,
    "first_seen": DATE, "last_seen": DATE, "first_run": KW, "last_run": KW, "exploit_public": BOOL, "sources": KW},
    _active_finding, date_field="last_seen", area="posture", label="Achado ativo"))
_add(Spec("active_runs", "active-runs", ("run_id",), {
    "run_id": KW, "target": KW, "started_at": DATE, "finished_at": DATE, "status": KW, "stage": KW, "detail": TEXT,
    "used_spiderfoot": BOOL, "used_nuclei": BOOL, "actor": KW, "authorization_ref": KW}, _active_run, area="spiderfoot", label="Varredura ativa"))
_add(Spec("active_run_findings", "active-run-findings", ("run_id", "finding_id"), {"run_id": KW, "finding_id": KW},
          _active_run_finding, area="spiderfoot", label="Achado × varredura"))
_add(Spec("active_assets", "active-assets", ("target", "host"), {
    "target": KW, "host": KW, "in_scope": BOOL, "ips": IP, "cnames": KW, "takeover": KW, "first_seen": DATE, "last_seen": DATE,
    "last_run": KW, "ports": {"type": "nested", "properties": {"port": INT, "protocol": KW, "service": KW}}},
    _active_asset, area="posture", label="Ativo (inventário)"))
_add(Spec("posture_scans", "posture-scans", ("id",), {
    "id": LONG, "domain": KW, "started_at": DATE, "completed_at": DATE, "provider": KW, "score": INT, "grade": KW, "asset_count": INT,
    "cve_count": INT, "finding_count": INT}, _posture_scan, date_field="completed_at", area="posture", label="Análise de postura"))
_add(Spec("posture_assets", "posture-assets", ("id",), {
    "id": LONG, "scan_id": LONG, "asset": KW, "asset_type": KW, "source": KW, "ips": IP}, _posture_asset, area="posture", label="Ativo da postura"))
_add(Spec("posture_findings", "posture-findings", ("id",), {
    "id": LONG, "scan_id": LONG, "severity": KW, "category": KW, "asset": KW, "detail": TEXT, "remediation": TEXT},
    _posture_finding, area="posture", label="Achado passivo"))
_add(Spec("spiderfoot_scans", "spiderfoot-scans", ("scan_id",), {
    "scan_id": KW, "name": KW, "target": KW, "term": KW, "profile": KW, "status": KW, "origin": KW, "created_at": DATE,
    "updated_at": DATE, "imported_at": DATE}, _sf_scan, area="spiderfoot", label="Escaneamento SpiderFoot"))
_add(Spec("spiderfoot_findings", "spiderfoot-findings", ("id",), {
    "id": KW, "type": KW, "content": TEXT_KW, "classification": KW, "confidence": INT, "target": KW, "first_seen": DATE,
    "last_seen": DATE, "first_scan_id": KW, "last_scan_id": KW}, _sf_finding, date_field="last_seen", area="spiderfoot", label="Achado SpiderFoot"))
_add(Spec("spiderfoot_scan_findings", "spiderfoot-scan-findings", ("scan_id", "finding_id"), {"scan_id": KW, "finding_id": KW},
          _sf_scan_finding, area="spiderfoot", label="Achado × escaneamento"))
_add(Spec("shodan_cache", "shodan", ("key",), {
    "key": KW, "kind": KW, "subject": KW, "ip": IP, "fetched_at": DATE, "score": FLOAT, "exploit_count": INT, "sources": KW},
    _shodan, date_field="fetched_at", area="ioc", label="Shodan"))
_add(Spec("news_articles", "news", ("id", "term"), {
    "id": KW, "term": KW, "first_seen": DATE, "published": DATE, "severity": KW, "source": KW, "url": KW, "summary": TEXT},
    _news, lifecycle="news", date_field="first_seen", area="brand", label="Notícia"))
_add(Spec("social_items", "social", ("id", "term"), {
    "id": KW, "term": KW, "kind": KW, "platform": KW, "first_seen": DATE, "severity": KW, "url": KW, "text": TEXT},
    _social, lifecycle="news", date_field="first_seen", area="brand", label="Menção à marca"))
_add(Spec("ug_items", "underground", ("id", "term"), {
    "id": KW, "term": KW, "source": KW, "first_seen": DATE, "severity": KW, "url": KW},
    _underground, lifecycle="news", date_field="first_seen", area="underground", label="Vazamento / dark web"))
_add(Spec("yara_rules", "yara", ("id",), {
    "id": LONG, "name": TEXT_KW, "rule_text": TEXT, "created_at": DATE, "updated_at": DATE, "author": KW, "source_kind": KW,
    "source_ref": KW, "indicator_id": KW, "report_id": KW, "iocs": KW}, _yara, area="ioc", label="Regra YARA"))
def _inference(r):
    return {"rel_id": r.get("rel_id"), "rule_id": r.get("rule_id"), "derived_at": r.get("derived_at"),
            "source_edges": [str(x) for x in _list(_j(r.get("source_edges_json")))[:200]], "explanation": _s(r.get("explanation"), 2000),
            "title": f"Inferência {r.get('rule_id')}", "keywords": [r.get("rel_id"), r.get("rule_id")],
            "search_text": _search(r.get("explanation"), r.get("rule_id"))}


def _decay(r):
    return {**_pick(r, {"observable_id": "s", "ioc_type": "s", "value": "s", "original_score": "i", "base_time": "d", "status": "s",
                        "revived_count": "i", "last_revived_at": "d", "updated_at": "d"}),
            "title": f"Decaimento {r.get('ioc_type')} {_s(r.get('value'), 200)}", "keywords": [r.get("value"), r.get("observable_id")]}


_add(Spec("kb_inferences", "kb-inferences", ("rel_id",), {"rel_id": KW, "rule_id": KW, "derived_at": DATE, "source_edges": KW,
                                                           "explanation": TEXT}, _inference, area="graph", label="Inferência"))
_add(Spec("ioc_decay", "ioc-decay", ("observable_id",), {"observable_id": KW, "ioc_type": KW, "value": KW, "original_score": INT,
                                                         "base_time": DATE, "status": KW, "revived_count": INT, "last_revived_at": DATE,
                                                         "updated_at": DATE}, _decay, area="graph", label="Decaimento de IOC"))
for _t in ("auth_audit", "active_audit", "vault_audit"):
    _add(Spec(_t, "audit", ("id",), AUDIT_FIELDS, _audit(_t), audit=True, date_field="created_at", label="Auditoria"))

# Evidência bruta (aparada) derivada dos achados: índice próprio com retenção curta (ILM "raw").
DERIVED_TYPES = {"raw-evidence": {
    "fields": {"source_table": KW, "ref_id": KW, "target": KW, "asset": KW, "ip": IP, "captured_at": DATE, "evidence_text": TEXT,
               "trimmed": BOOL},
    "lifecycle": "raw", "area": "posture", "label": "Evidência bruta"}}
SPECS["active_findings"].derived.append(_raw_from_active)
SPECS["posture_findings"].derived.append(_raw_from_posture)

LOCAL_ONLY = ("inference_rules", "inference_runs", "decay_settings", "auth_users", "auth_sessions", "auth_failures", "secrets_vault", "vault_meta", "kb_meta", "active_settings",
              "active_cache", "shodan_settings", "shodan_usage", "spiderfoot_scope", "spiderfoot_meta", "td_settings",
              "news_terms", "news_feeds", "social_official", "tg_channels", "tech_watch", "posture_targets", "td_cases",
              "td_events", "td_templates", "agent_messages")
SEARCHABLE = ("kb-objects", "investigations", "active-findings", "posture-findings", "spiderfoot-findings", "shodan", "news", "social",
              "underground", "yara", "raw-evidence")


def all_types() -> dict[str, dict[str, Any]]:
    """tipo → {fields, lifecycle, audit, tables}."""
    out: dict[str, dict[str, Any]] = {}
    for spec in SPECS.values():
        t = out.setdefault(spec.type, {"fields": {}, "lifecycle": spec.lifecycle, "audit": spec.audit, "tables": [],
                                       "area": spec.area, "label": spec.label})
        t["fields"].update(spec.fields)
        t["tables"].append(spec.table)
    for name, d in DERIVED_TYPES.items():
        out[name] = {"fields": d["fields"], "lifecycle": d["lifecycle"], "audit": False, "tables": [], "area": d["area"], "label": d["label"]}
    return out


def mapping(type_name: str) -> dict[str, Any]:
    t = all_types()[type_name]
    return {"dynamic": False, "properties": {**COMMON, **t["fields"]}}


def build_docs(spec: Spec, row: dict[str, Any], key_values: list[Any], now: str, max_chars: int) -> list[tuple[str, str, dict[str, Any]]]:
    """(tipo, _id, documento) para a linha + documentos derivados (evidência bruta)."""
    doc = spec.build(row)
    did = doc_id(spec, key_values)
    doc.update(doc_id=did, table=spec.table)
    if "tlp" not in doc and row.get("tlp"):
        doc["tlp"] = row.get("tlp")
    doc["keywords"] = sorted({str(k)[:1000] for k in doc.get("keywords") or [] if k})
    doc = {k: v for k, v in doc.items() if v not in (None, "", [])}
    doc["checksum"] = checksum(doc)
    doc["synced_at"] = now
    out = [(spec.type, did, doc)]
    for fn in spec.derived:
        for t, d_id, d in fn(row, max_chars):
            d = {k: v for k, v in d.items() if v not in (None, "", [])}
            d.update(doc_id=d_id, table=t)
            d["keywords"] = sorted({str(k)[:1000] for k in d.get("keywords") or [] if k})
            d["checksum"] = checksum(d)
            d["synced_at"] = now
            out.append((t, d_id, d))
    return out


def derived_ids(spec: Spec, key_values: list[Any]) -> list[tuple[str, str]]:
    if spec.table == "active_findings":
        return [("raw-evidence", f"active_findings:{key_values[0]}")]
    if spec.table == "posture_findings":
        return [("raw-evidence", f"posture_findings:{key_values[0]}")]
    return []
