"""Persistência SQLite da base de conhecimento STIX 2.1 (v2.3.0).

Tabelas (migração aditiva, bancos existentes são preservados):

* ``kb_objects``        SDOs e SCOs (JSON STIX completo + colunas de busca)
* ``kb_aliases``        chaves alternativas (hashes, nomes e aliases) → id do objeto
* ``kb_relationships``  SROs: ``relationship`` e ``sighting``
* ``kb_report_refs``    proveniência: cada objeto/relação ligado a ≥ 1 relatório, com confiança e evidência
* ``kb_meta``           marcas de migração e da importação do ATT&CK
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import uuid
from contextlib import contextmanager
from typing import Any, Iterable, Iterator

from ..storage.base import KnowledgeRepository
from . import stix

SCHEMA = """
CREATE TABLE IF NOT EXISTS kb_objects (
 id TEXT PRIMARY KEY, type TEXT NOT NULL, name TEXT NOT NULL, name_key TEXT NOT NULL,
 created TEXT NOT NULL, modified TEXT NOT NULL, confidence INTEGER, tlp TEXT NOT NULL,
 created_by_ref TEXT, first_seen TEXT, last_seen TEXT, origin TEXT NOT NULL, data_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS kb_objects_type ON kb_objects(type);
CREATE INDEX IF NOT EXISTS kb_objects_name ON kb_objects(name_key);
CREATE TABLE IF NOT EXISTS kb_aliases (alias TEXT NOT NULL, object_id TEXT NOT NULL, PRIMARY KEY(alias, object_id));
CREATE TABLE IF NOT EXISTS kb_relationships (
 id TEXT PRIMARY KEY, type TEXT NOT NULL, relationship_type TEXT NOT NULL, source_ref TEXT NOT NULL,
 target_ref TEXT NOT NULL, created TEXT NOT NULL, modified TEXT NOT NULL, confidence INTEGER, tlp TEXT NOT NULL,
 first_seen TEXT, last_seen TEXT, unverified INTEGER NOT NULL DEFAULT 0, origin TEXT NOT NULL, data_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS kb_rel_source ON kb_relationships(source_ref);
CREATE INDEX IF NOT EXISTS kb_rel_target ON kb_relationships(target_ref);
CREATE TABLE IF NOT EXISTS kb_report_refs (
 report_id TEXT NOT NULL, ref_id TEXT NOT NULL, confidence INTEGER, evidence TEXT, added_at TEXT NOT NULL,
 PRIMARY KEY(report_id, ref_id)
);
CREATE INDEX IF NOT EXISTS kb_refs_ref ON kb_report_refs(ref_id);
CREATE TABLE IF NOT EXISTS kb_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""

# Identidades das fontes. "group" agrupa fontes do mesmo produtor: fontes do mesmo grupo
# (ex.: MalwareBazaar, ThreatFox e URLhaus, todas da abuse.ch) NÃO contam como independentes.
MITRE_IDENTITY = "identity--c78cb6e5-0c4b-4611-8297-d1b8b55e40b5"
SOURCES: dict[str, dict[str, Any]] = {
    "cti": {"name": "CTI local (investigações)", "group": "cti", "class": "system"},
    "yara": {"name": "CTI — biblioteca de regras YARA", "group": "cti", "class": "system"},
    "shodan": {"name": "Shodan (dados indexados)", "group": "shodan", "class": "organization"},
    "mitre": {"name": "The MITRE Corporation (ATT&CK)", "group": "mitre", "class": "organization", "id": MITRE_IDENTITY},
    "malwarebazaar": {"name": "MalwareBazaar (abuse.ch)", "group": "abuse.ch", "class": "organization"},
    "threatfox": {"name": "ThreatFox (abuse.ch)", "group": "abuse.ch", "class": "organization"},
    "urlhaus": {"name": "URLhaus (abuse.ch)", "group": "abuse.ch", "class": "organization"},
    "feodo_tracker": {"name": "Feodo Tracker (abuse.ch)", "group": "abuse.ch", "class": "organization"},
    "hybrid_analysis": {"name": "Hybrid Analysis", "group": "hybrid_analysis", "class": "organization"},
    "otx": {"name": "AlienVault OTX", "group": "otx", "class": "organization"},
    "ransomware.live": {"name": "ransomware.live", "group": "ransomware.live", "class": "organization"},
    "correlacao": {"name": "Correlação de eventos do ambiente (CrowdStrike/Wazuh)", "group": "ambiente", "class": "system"},
    "analista": {"name": "Analista do CTI", "group": "analista", "class": "individual"},
    "spiderfoot": {"name": "SpiderFoot (varredura ativa autorizada)", "group": "spiderfoot", "class": "system"},
    "nuclei": {"name": "nuclei (validação ativa autorizada)", "group": "nuclei", "class": "system"},
    "projectdiscovery": {"name": "ProjectDiscovery subfinder/dnsx/naabu/httpx (inventário autorizado)", "group": "projectdiscovery",
                         "class": "system"},
    "inferencia": {"name": "CTI — motor de inferência (regras explicáveis)", "group": "cti", "class": "system"},
    "falcon": {"name": "CrowdStrike Falcon (alertas do ambiente)", "group": "crowdstrike", "class": "system"},
    "wazuh": {"name": "Wazuh (alertas do indexador)", "group": "wazuh", "class": "system"},
}
STATUS_ORDER = {"confirmado": 0, "suspeito": 1, "referência MITRE": 2, "não verificado": 3, "inferido": 4}


def source_identity_id(key: str) -> str:
    src = SOURCES[key]
    return src.get("id") or stix.stable_id("identity", "fonte", key)


def default_tlp() -> str:
    value = os.getenv("CTI_KB_DEFAULT_TLP", stix.DEFAULT_TLP).strip().upper()
    return value if value in stix.TLP else stix.DEFAULT_TLP


def _name_of(obj: dict[str, Any]) -> str:
    t = obj.get("type")
    if t == "file":
        h = obj.get("hashes") or {}
        return h.get("SHA-256") or h.get("SHA-1") or h.get("MD5") or obj.get("name") or "arquivo"
    if t == "software":
        return f"{obj.get('name')} {obj.get('version') or ''}".strip()
    if t in stix.SCO_TYPES:
        return str(obj.get("value"))
    if t == "note":
        return str(obj.get("abstract") or obj.get("content") or "nota")[:120]
    if t == "indicator":
        return str(obj.get("name") or obj.get("pattern"))[:200]
    return str(obj.get("name") or obj.get("id"))


def _merge_list(a: list | None, b: list | None, key=None) -> list:
    out, seen = [], set()
    for x in list(a or []) + list(b or []):
        k = json.dumps(x, sort_keys=True) if key is None else key(x)
        if k not in seen:
            seen.add(k)
            out.append(x)
    return out


def _min(a, b):
    return min(x for x in (a, b) if x) if (a or b) else None


def _max(a, b):
    return max(x for x in (a, b) if x) if (a or b) else None


class Store(KnowledgeRepository):
    """Implementação SQLite do ``KnowledgeRepository`` (cti/storage)."""

    def __init__(self, conn: sqlite3.Connection):
        self.c = conn

    # ------------------------------------------------------------------ meta
    def meta(self, key: str, default: Any = None) -> Any:
        row = self.c.execute("SELECT value FROM kb_meta WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def set_meta(self, key: str, value: Any) -> None:
        self.c.execute("INSERT OR REPLACE INTO kb_meta(key,value) VALUES (?,?)", (key, json.dumps(value, ensure_ascii=False)))

    # ------------------------------------------------------------------ identidades e relatórios
    def source_identity(self, key: str) -> str:
        src = SOURCES[key]
        ident = {"type": "identity", "spec_version": stix.SPEC, "id": source_identity_id(key), "created": "2026-12-15T00:00:00.000Z",
                 "modified": "2026-12-15T00:00:00.000Z", "name": src["name"], "identity_class": src["class"],
                 "x_cti_source_group": src["group"], "object_marking_refs": [stix.TLP["TLP:CLEAR"]]}
        if not self.c.execute("SELECT 1 FROM kb_objects WHERE id=?", (ident["id"],)).fetchone():
            self.upsert_object(ident, origin="fonte", confidence=100, tlp="TLP:CLEAR", aliases=False)
        return ident["id"]

    def report(self, key: tuple, name: str, source: str, published: str | None = None, confidence: int = 50,
               description: str = "", external_references: list | None = None, tlp: str | None = None,
               origin: str | None = None, labels: list[str] | None = None) -> str:
        """Cria (ou reaproveita) um relatório de proveniência com id estável derivado de ``key``."""
        rid = stix.stable_id("report", *key)
        published = stix.ts(published) or stix.now()
        obj = {"type": "report", "spec_version": stix.SPEC, "id": rid, "created": published, "modified": published,
               "name": name[:300], "published": published, "report_types": labels or ["threat-report"],
               "created_by_ref": self.source_identity(source), "confidence": int(confidence),
               "object_refs": [], "x_cti_source": source}
        if description:
            obj["description"] = description[:2000]
        if external_references:
            obj["external_references"] = external_references
        self.upsert_object(obj, origin=origin or source, confidence=confidence, tlp=tlp, aliases=False)
        return rid

    def link(self, report_id: str, ref_id: str, confidence: int | None = None, evidence: str = "") -> None:
        row = self.c.execute("SELECT confidence FROM kb_report_refs WHERE report_id=? AND ref_id=?", (report_id, ref_id)).fetchone()
        if row:
            if confidence is not None and (row[0] is None or confidence > row[0]):
                self.c.execute("UPDATE kb_report_refs SET confidence=?, evidence=? WHERE report_id=? AND ref_id=?",
                               (confidence, evidence[:500], report_id, ref_id))
            return
        self.c.execute("INSERT INTO kb_report_refs(report_id,ref_id,confidence,evidence,added_at) VALUES (?,?,?,?,?)",
                       (report_id, ref_id, confidence, evidence[:500], stix.now()))

    # ------------------------------------------------------------------ objetos
    def get_raw(self, oid: str) -> dict[str, Any] | None:
        row = self.c.execute("SELECT data_json FROM kb_objects WHERE id=?", (oid,)).fetchone()
        if row:
            return json.loads(row[0])
        row = self.c.execute("SELECT data_json FROM kb_relationships WHERE id=?", (oid,)).fetchone()
        return json.loads(row[0]) if row else None

    def upsert_object(self, obj: dict[str, Any], origin: str, confidence: int | None = None, tlp: str | None = None,
                      aliases: bool = True, extra_aliases: Iterable[str] = ()) -> str:
        obj = dict(obj)
        t = obj["type"]
        stamp = stix.now()
        tlp = tlp if tlp in stix.TLP else default_tlp()
        if t not in stix.SCO_TYPES:
            obj.setdefault("created", stamp)
            obj.setdefault("modified", obj["created"])
            if confidence is not None:
                obj.setdefault("confidence", int(confidence))
        obj["spec_version"] = stix.SPEC
        obj["object_marking_refs"] = [stix.TLP[tlp]]
        old = self.get_raw(obj["id"])
        if old:
            merged = dict(old)
            for k, v in obj.items():
                if k in ("created", "id", "type"):
                    continue
                if k in ("external_references", "aliases", "x_mitre_aliases", "labels", "kill_chain_phases", "sectors",
                         "x_cti_tags"):
                    merged[k] = _merge_list(old.get(k), v)
                elif k == "hashes":
                    merged[k] = {**(old.get("hashes") or {}), **(v or {})}
                elif k in ("first_seen",):
                    merged[k] = _min(old.get(k), v)
                elif k in ("last_seen", "modified"):
                    merged[k] = _max(old.get(k), v)
                elif k == "confidence":
                    merged[k] = max(int(old.get(k) or 0), int(v or 0))
                elif k == "object_marking_refs":
                    merged[k] = old.get(k) or v  # a marcação existente prevalece (pode ter sido ajustada pelo analista)
                elif v not in (None, "", [], {}):
                    merged[k] = v
            obj = merged
        tlp_label = stix.TLP_BY_ID.get((obj.get("object_marking_refs") or [""])[0], tlp)
        name = _name_of(obj)
        self.c.execute(
            "INSERT OR REPLACE INTO kb_objects(id,type,name,name_key,created,modified,confidence,tlp,created_by_ref,first_seen,"
            "last_seen,origin,data_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,COALESCE((SELECT origin FROM kb_objects WHERE id=?),?),?)",
            (obj["id"], t, name[:500], stix.name_key(name), obj.get("created") or stamp, obj.get("modified") or stamp,
             obj.get("confidence"), tlp_label, obj.get("created_by_ref"), obj.get("first_seen"), obj.get("last_seen"),
             obj["id"], origin, json.dumps(obj, ensure_ascii=False)))
        if aliases:
            keys = set(extra_aliases)
            if t == "file":
                keys |= {f"hash:{h.lower()}" for h in (obj.get("hashes") or {}).values()}
            elif t == "software":
                keys.add(f"software:{stix.name_key(_name_of(obj))}")
            elif t in stix.SCO_TYPES:
                keys.add(f"value:{t}:{str(obj['value']).lower()}")
            else:
                for n in [obj.get("name")] + list(obj.get("aliases") or []) + list(obj.get("x_mitre_aliases") or []):
                    if n:
                        keys.add(f"name:{t}:{stix.name_key(n)}")
                for ref in obj.get("external_references") or []:
                    if ref.get("source_name") in ("mitre-attack", "cve") and ref.get("external_id"):
                        keys.add(f"extid:{str(ref['external_id']).lower()}")
            self.c.executemany("INSERT OR IGNORE INTO kb_aliases(alias,object_id) VALUES (?,?)", [(k, obj["id"]) for k in keys])
        return obj["id"]

    def find_alias(self, alias: str) -> str | None:
        row = self.c.execute("SELECT object_id FROM kb_aliases WHERE alias=? ORDER BY object_id LIMIT 1", (alias,)).fetchone()
        return row[0] if row else None

    def find_named(self, types: Iterable[str], name: str) -> str | None:
        """Objeto existente cujo nome ou alias é exatamente ``name`` (sem inferência)."""
        key = stix.name_key(name)
        for t in types:
            oid = self.find_alias(f"name:{t}:{key}")
            if oid:
                return oid
        return None

    def observable(self, ioc_type: str, value: str, extra_hashes: dict[str, str] | None = None,
                   first_seen: str | None = None, last_seen: str | None = None, origin: str = "cti") -> str:
        sco_type, props = stix.sco_props(ioc_type, value, extra_hashes)
        existing = None
        if sco_type == "file":
            for h in props["hashes"].values():
                existing = existing or self.find_alias(f"hash:{h}")
        else:
            existing = self.find_alias(f"value:{sco_type}:{str(props['value']).lower()}")
        obj = {"type": sco_type, "id": existing or stix.sco_id(sco_type, props), **props}
        if first_seen:
            obj["x_cti_first_seen"] = stix.ts(first_seen)
        oid = self.upsert_object(obj, origin=origin)
        if first_seen or last_seen:
            row = self.c.execute("SELECT first_seen,last_seen FROM kb_objects WHERE id=?", (oid,)).fetchone()
            self.c.execute("UPDATE kb_objects SET first_seen=?, last_seen=? WHERE id=?",
                           (_min(row[0], stix.ts(first_seen)), _max(row[1], stix.ts(last_seen or first_seen)), oid))
        return oid

    def named(self, t: str, name: str, origin: str, created_by: str | None, confidence: int, tlp: str | None = None,
              extra: dict[str, Any] | None = None, lookup_types: Iterable[str] | None = None) -> str:
        """SDO por nome: reaproveita objeto existente com o mesmo nome/alias (ex.: o do ATT&CK) ou cria um novo."""
        name = re.sub(r"\s+", " ", str(name)).strip()[:200]
        if not name:
            raise ValueError("nome vazio")
        oid = self.find_named(lookup_types or [t], name)
        if oid:
            if extra:
                cur = self.get_raw(oid) or {}
                patch = {k: v for k, v in extra.items() if k in ("first_seen", "last_seen", "external_references", "sectors", "x_cti_tags")}
                if patch:
                    self.upsert_object({**cur, **patch}, origin=origin)
            return oid
        obj = {"type": t, "id": stix.stable_id(t, name), "name": name, **(extra or {})}
        if created_by:
            obj["created_by_ref"] = created_by
        if t == "malware":
            obj.setdefault("is_family", True)
        return self.upsert_object(obj, origin=origin, confidence=confidence, tlp=tlp)

    # ------------------------------------------------------------------ relações
    def relate(self, source_ref: str, rel_type: str, target_ref: str, report_id: str, confidence: int, evidence: str,
               origin: str, created_by: str | None = None, unverified: bool = False, first_seen: str | None = None,
               last_seen: str | None = None, tlp: str | None = None, rid: str | None = None,
               extra: dict[str, Any] | None = None) -> str:
        if rel_type not in stix.REL_TYPES:
            raise ValueError(f"Tipo de relação não suportado: {rel_type}")
        if source_ref == target_ref:
            raise ValueError("Relação de um objeto com ele mesmo")
        rid = rid or stix.stable_id("relationship", source_ref, rel_type, target_ref)
        stamp = stix.now()
        tlp = tlp if tlp in stix.TLP else default_tlp()
        row = self.c.execute("SELECT data_json, confidence, first_seen, last_seen, unverified FROM kb_relationships WHERE id=?",
                             (rid,)).fetchone()
        if row:
            data = json.loads(row[0])
            data["modified"] = max(data.get("modified") or stamp, stamp)
            conf = max(int(row[1] or 0), int(confidence))
            data["confidence"] = conf
            fs, ls = _min(row[2], stix.ts(first_seen)), _max(row[3], stix.ts(last_seen))
            unv = int(row[4]) and unverified
        else:
            data = {"type": "relationship", "spec_version": stix.SPEC, "id": rid, "created": stamp, "modified": stamp,
                    "relationship_type": rel_type, "source_ref": source_ref, "target_ref": target_ref,
                    "confidence": int(confidence), "object_marking_refs": [stix.TLP[tlp]], **(extra or {})}
            if created_by:
                data["created_by_ref"] = created_by
            conf, fs, ls, unv = int(confidence), stix.ts(first_seen), stix.ts(last_seen), unverified
        if fs:
            data["start_time"] = fs
        if ls:
            data["stop_time"] = ls
        if unv:
            data["x_cti_unverified"] = True
        elif "x_cti_unverified" in data:
            data.pop("x_cti_unverified")
        self.c.execute(
            "INSERT OR REPLACE INTO kb_relationships(id,type,relationship_type,source_ref,target_ref,created,modified,confidence,"
            "tlp,first_seen,last_seen,unverified,origin,data_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,"
            "COALESCE((SELECT origin FROM kb_relationships WHERE id=?),?),?)",
            (rid, "relationship", rel_type, source_ref, target_ref, data["created"], data["modified"], conf,
             stix.TLP_BY_ID.get(data["object_marking_refs"][0], tlp), fs, ls, int(bool(unv)), rid, origin,
             json.dumps(data, ensure_ascii=False)))
        self.link(report_id, rid, confidence, evidence)
        return rid

    def sighting(self, observable_id: str, where_identity: str, report_id: str, count: int, first_seen: str,
                 last_seen: str, evidence: str, confidence: int = 80, origin: str = "correlacao",
                 extra: dict[str, Any] | None = None) -> str:
        """Avistamento no ambiente: indicador (SDO) baseado no observável + sighting STIX."""
        obs = self.get_raw(observable_id) or {}
        t = obs.get("type")
        if t == "file":
            algo, h = next(iter(stix._choose_hash(obs.get("hashes") or {}).items()))
            pattern = f"[file:hashes.'{algo}' = '{h}']"
        else:
            pattern = f"[{t}:value = '{str(obs.get('value', '')).replace(chr(39), chr(92) + chr(39))}']"
        ind_id = stix.stable_id("indicator", pattern)
        cti = self.source_identity("cti")
        if not self.c.execute("SELECT 1 FROM kb_objects WHERE id=?", (ind_id,)).fetchone():
            self.upsert_object({"type": "indicator", "id": ind_id, "name": f"Indicador: {_name_of(obs)}", "pattern": pattern,
                                "pattern_type": "stix", "valid_from": stix.ts(first_seen) or stix.now(),
                                "indicator_types": ["malicious-activity"], "created_by_ref": cti},
                               origin=origin, confidence=confidence)
        self.link(report_id, ind_id, confidence, "indicador derivado do observável avistado")
        self.relate(ind_id, "based-on", observable_id, report_id, confidence, "padrão STIX do observável", origin, cti)
        sid = stix.stable_id("sighting", observable_id, where_identity, (first_seen or "")[:10])
        row = self.c.execute("SELECT data_json FROM kb_relationships WHERE id=?", (sid,)).fetchone()
        fs, ls = stix.ts(first_seen) or stix.now(), stix.ts(last_seen) or stix.now()
        if row:
            data = json.loads(row[0])
            data["count"] = max(int(data.get("count") or 0), int(count))
            data["first_seen"], data["last_seen"] = min(data["first_seen"], fs), max(data["last_seen"], ls)
            data["modified"] = stix.now()
        else:
            stamp = stix.now()
            data = {"type": "sighting", "spec_version": stix.SPEC, "id": sid, "created": stamp, "modified": stamp,
                    "sighting_of_ref": ind_id, "where_sighted_refs": [where_identity], "count": int(count),
                    "first_seen": fs, "last_seen": ls, "confidence": confidence, "created_by_ref": cti,
                    "object_marking_refs": [stix.TLP[default_tlp()]], "x_cti_observable_ref": observable_id,
                    "description": evidence[:500], **(extra or {})}
        self.c.execute(
            "INSERT OR REPLACE INTO kb_relationships(id,type,relationship_type,source_ref,target_ref,created,modified,confidence,"
            "tlp,first_seen,last_seen,unverified,origin,data_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,0,?,?)",
            (sid, "sighting", "sighted", observable_id, where_identity, data["created"], data["modified"], confidence,
             stix.TLP_BY_ID.get(data["object_marking_refs"][0], default_tlp()), data["first_seen"], data["last_seen"],
             origin, json.dumps(data, ensure_ascii=False)))
        self.link(report_id, sid, confidence, evidence)
        return sid

    # ------------------------------------------------------------------ leitura
    def sources_of(self, ref_id: str) -> list[dict[str, Any]]:
        rows = self.c.execute(
            "SELECT r.report_id, r.confidence, r.evidence, r.added_at, o.data_json FROM kb_report_refs r "
            "JOIN kb_objects o ON o.id = r.report_id WHERE r.ref_id=? ORDER BY r.added_at", (ref_id,)).fetchall()
        out = []
        for rid, conf, evidence, added, data in rows:
            rep = json.loads(data)
            ident = self.get_raw(rep.get("created_by_ref") or "") or {}
            out.append({"report_id": rid, "report": rep.get("name"), "published": rep.get("published"), "added_at": added,
                        "confidence": conf, "evidence": evidence or "", "source": ident.get("name") or rep.get("x_cti_source"),
                        "source_id": rep.get("created_by_ref"), "source_group": ident.get("x_cti_source_group") or rep.get("x_cti_source"),
                        "external_references": [r for r in rep.get("external_references") or []
                                                if str(r.get("url", "")).startswith("https://")][:5]})
        return out

    def status_of(self, ref_id: str, sources: list[dict[str, Any]] | None = None, unverified: bool | None = None) -> str:
        row = self.c.execute("SELECT origin FROM kb_relationships WHERE id=?", (ref_id,)).fetchone()
        if row and row[0] == "inferencia":
            return "inferido"  # v2.4.0: inferência nunca é "confirmado", nem com várias fontes nas arestas de origem
        sources = self.sources_of(ref_id) if sources is None else sources
        if unverified is None:
            row = self.c.execute("SELECT unverified FROM kb_relationships WHERE id=?", (ref_id,)).fetchone()
            unverified = bool(row and row[0])
        if unverified:
            return "não verificado"
        groups = {s["source_group"] for s in sources if s.get("source_group") not in (None, "cti")}
        if groups == {"mitre"}:
            return "referência MITRE"
        if len(groups) >= 2:
            return "confirmado"
        best = max([s["confidence"] or 0 for s in sources] or [0])
        return "suspeito" if groups and best >= 50 else "não verificado"

    def node(self, oid: str) -> dict[str, Any] | None:
        row = self.c.execute("SELECT id,type,name,confidence,tlp,first_seen,last_seen,origin,data_json FROM kb_objects WHERE id=?",
                             (oid,)).fetchone()
        if not row:
            return None
        data = json.loads(row["data_json"])
        ext = next((r.get("external_id") for r in data.get("external_references") or []
                    if r.get("source_name") == "mitre-attack" and r.get("external_id")), None)
        return {"id": row["id"], "type": row["type"], "name": row["name"], "confidence": row["confidence"], "tlp": row["tlp"],
                "first_seen": row["first_seen"] or data.get("first_seen"), "last_seen": row["last_seen"] or data.get("last_seen"),
                "origin": row["origin"], "external_id": ext,
                "aliases": (data.get("aliases") or data.get("x_mitre_aliases") or [])[:12],
                "description": str(data.get("description") or "")[:600]}

    def edge(self, row: sqlite3.Row) -> dict[str, Any]:
        data = json.loads(row["data_json"])
        label = "avistado em" if row["type"] == "sighting" else row["relationship_type"]
        return {"id": row["id"], "type": row["type"], "relationship_type": row["relationship_type"], "label": label,
                "source": row["source_ref"], "target": row["target_ref"], "confidence": row["confidence"], "tlp": row["tlp"],
                "first_seen": row["first_seen"], "last_seen": row["last_seen"], "unverified": bool(row["unverified"]),
                "origin": row["origin"], "count": data.get("count"), "inferred": row["origin"] == "inferencia",
                "rule": data.get("x_cti_rule"), "status": self.status_of(row["id"], unverified=bool(row["unverified"]))}


@contextmanager
def kb(path=None) -> Iterator[Store]:
    """Repositório da base de conhecimento pelo backend configurado (SQLite na v2.3.0)."""
    from ..storage import backend
    with backend().knowledge(path) as store:
        yield store


def new_bundle_id() -> str:
    return f"bundle--{uuid.uuid4()}"
