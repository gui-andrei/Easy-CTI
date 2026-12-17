"""Consultas da base de conhecimento: busca, vizinhos, proveniência, bundle STIX, matriz ATT&CK (v2.3.0)."""
from __future__ import annotations

import json
from typing import Any, Iterable

from .. import __version__
from ..normalization import normalize
from . import stix
from .attack import tactics as attack_tactics
from .store import STATUS_ORDER, Store, kb, new_bundle_id

GRAPH_TYPES = sorted(stix.SDO_TYPES | stix.SCO_TYPES)
ACTOR_TYPES = {"intrusion-set", "threat-actor", "campaign"}
SOFTWARE_TYPES = {"malware", "tool"}


def _check_id(oid: str) -> str:
    if not isinstance(oid, str) or not stix.ID_RE.match(oid):
        raise ValueError("Id STIX inválido (formato tipo--uuid).")
    return oid


def stats(path=None) -> dict[str, Any]:
    with kb(path) as s:
        by_type = {r[0]: r[1] for r in s.c.execute("SELECT type, COUNT(*) FROM kb_objects GROUP BY type")}
        by_rel = {r[0]: r[1] for r in s.c.execute("SELECT relationship_type, COUNT(*) FROM kb_relationships GROUP BY relationship_type")}
        by_origin = {r[0]: r[1] for r in s.c.execute("SELECT origin, COUNT(*) FROM kb_objects GROUP BY origin")}
        unverified = s.c.execute("SELECT COUNT(*) FROM kb_relationships WHERE unverified=1").fetchone()[0]
        return {"objects": sum(by_type.values()), "relationships": sum(by_rel.values()), "reports": by_type.get("report", 0),
                "sightings": by_rel.get("sighted", 0), "by_type": by_type, "by_relationship": by_rel, "by_origin": by_origin,
                "unverified_relationships": unverified, "attack_import": s.meta("attack_import"),
                "migration": s.meta("migration"), "default_tlp": stix.DEFAULT_TLP}


def resolve(s: Store, q: str) -> str | None:
    """IOC (hash/IP/domínio/URL/CVE), id STIX, ID do ATT&CK (T1059, G0007) ou nome exato → id."""
    q = (q or "").strip()
    if stix.ID_RE.match(q):
        return q if s.get_raw(q) else None
    try:
        ioc = normalize(q)
        if ioc.type in ("md5", "sha1", "sha256"):
            return s.find_alias(f"hash:{ioc.value}")
        if ioc.type == "cve":
            return s.find_alias(f"name:vulnerability:{ioc.value.lower()}")
        if ioc.type in stix.IOC_TO_SCO:
            return s.find_alias(f"value:{stix.IOC_TO_SCO[ioc.type]}:{ioc.value.lower()}")
    except ValueError:
        pass
    oid = s.find_alias(f"extid:{q.lower()}")
    if oid:
        return oid
    row = s.c.execute("SELECT object_id FROM kb_aliases WHERE alias LIKE ? ORDER BY object_id LIMIT 1",
                      (f"name:%:{stix.name_key(q)}",)).fetchone()
    return row[0] if row else None


def search(q: str = "", types: Iterable[str] | None = None, limit: int = 50, path=None) -> dict[str, Any]:
    q = (q or "").strip()[:200]
    limit = max(1, min(500, int(limit)))
    types = [t for t in (types or []) if t in GRAPH_TYPES]
    with kb(path) as s:
        exact = resolve(s, q) if q else None
        sql, args = "SELECT DISTINCT o.id FROM kb_objects o", []
        where = ["o.type NOT IN ('identity','report','note','indicator','software')"] if not types else [
            "o.type IN (%s)" % ",".join("?" * len(types))]
        args += types
        if q:
            sql += " LEFT JOIN kb_aliases a ON a.object_id=o.id"
            where.append("(o.name_key LIKE ? OR a.alias LIKE ?)")
            args += [f"%{stix.name_key(q)}%", f"%{q.lower()}%"]
        sql += " WHERE " + " AND ".join(where) + " ORDER BY CASE o.origin WHEN 'mitre' THEN 1 ELSE 0 END, o.modified DESC LIMIT ?"
        ids = _cluster_search(q, types, limit)
        if ids is None:
            ids = [r[0] for r in s.c.execute(sql, args + [limit])]
        else:
            known = {r[0] for r in s.c.execute(f"SELECT id FROM kb_objects WHERE id IN ({','.join('?' * len(ids))})", ids)} if ids else set()
            ids = [i for i in ids if i in known]
        if exact and exact not in ids:
            ids.insert(0, exact)
        items = [s.node(i) for i in ids]
        for it in items:
            it["degree"] = s.c.execute("SELECT COUNT(*) FROM kb_relationships WHERE source_ref=? OR target_ref=?",
                                       (it["id"], it["id"])).fetchone()[0]
        return {"query": q, "exact": exact, "count": len(items), "items": items}


def _expired(s, oid: str) -> bool:
    from .decay import is_expired
    return is_expired(s, oid)


DECAY_TYPES = ("ipv4-addr", "ipv6-addr", "domain-name", "url", "file", "email-addr")


def _cluster_search(q: str, types: list[str], limit: int) -> list[str] | None:
    """v2.4.0: com backend Elasticsearch/OpenSearch, a busca textual vai ao índice de objetos (match/keyword em vez de
    LIKE '%termo%'). Em qualquer falha do cluster volta ao SQLite (a cópia operacional local)."""
    from ..storage import is_cluster
    if not is_cluster() or not q:
        return None
    try:
        from ..storage.elasticsearch import graph_search_ids
        return graph_search_ids(q, types, ["identity", "report", "note", "indicator", "software"], limit)
    except Exception as exc:  # noqa: BLE001
        import logging
        logging.getLogger("cti.knowledge").warning("Busca do grafo no cluster indisponível (%s); usando o SQLite.", type(exc).__name__)
        return None


def get_object(oid: str, path=None) -> dict[str, Any]:
    _check_id(oid)
    with kb(path) as s:
        node = s.node(oid)
        if node:
            raw = s.get_raw(oid)
            sources = s.sources_of(oid)
            node.update(stix=raw, sources=sources, status=s.status_of(oid, sources, unverified=False))
            return node
        row = s.c.execute("SELECT * FROM kb_relationships WHERE id=?", (oid,)).fetchone()
        if not row:
            raise LookupError("Objeto não encontrado na base de conhecimento")
        edge = s.edge(row)
        edge.update(stix=json.loads(row["data_json"]), sources=s.sources_of(oid),
                    source_node=s.node(row["source_ref"]), target_node=s.node(row["target_ref"]))
        return edge


def neighbors(oid: str, types: Iterable[str] | None = None, min_confidence: int = 0, limit: int = 60,
              include_reference: bool = True, path=None) -> dict[str, Any]:
    _check_id(oid)
    limit = max(1, min(300, int(limit)))
    types = {t for t in (types or []) if t in GRAPH_TYPES}
    with kb(path) as s:
        center = s.node(oid)
        if not center:
            raise LookupError("Objeto não encontrado na base de conhecimento")
        rows = s.c.execute("SELECT * FROM kb_relationships WHERE (source_ref=? OR target_ref=?) AND COALESCE(confidence,0)>=? "
                           "ORDER BY CASE origin WHEN 'mitre' THEN 1 ELSE 0 END, confidence DESC, modified DESC",
                           (oid, oid, int(min_confidence))).fetchall()
        nodes, edges, total = {oid: center}, [], 0
        for r in rows:
            other = r["target_ref"] if r["source_ref"] == oid else r["source_ref"]
            if not include_reference and r["origin"] == "mitre":
                continue
            n = nodes.get(other) or s.node(other)
            if not n or (types and n["type"] not in types):
                continue
            total += 1
            if len(edges) >= limit:
                continue
            nodes[other] = n
            edges.append(s.edge(r))
        for n in nodes.values():
            n["status"] = s.status_of(n["id"], unverified=False)
        return {"center": oid, "nodes": list(nodes.values()), "edges": edges, "total_neighbors": total,
                "truncated": total > len(edges)}


def relationships(source: str | None = None, target: str | None = None, rel_type: str | None = None, limit: int = 200,
                  path=None) -> dict[str, Any]:
    sql, args = "SELECT * FROM kb_relationships WHERE 1=1", []
    for col, val in (("source_ref", source), ("target_ref", target)):
        if val:
            sql += f" AND {col}=?"
            args.append(_check_id(val))
    if rel_type:
        sql += " AND relationship_type=?"
        args.append(rel_type)
    sql += " ORDER BY modified DESC LIMIT ?"
    with kb(path) as s:
        return {"relationships": [s.edge(r) for r in s.c.execute(sql, args + [max(1, min(2000, int(limit)))])]}


def reports(limit: int = 100, q: str = "", path=None) -> dict[str, Any]:
    with kb(path) as s:
        rows = s.c.execute("SELECT id FROM kb_objects WHERE type='report' AND name_key LIKE ? ORDER BY modified DESC LIMIT ?",
                           (f"%{stix.name_key(q)}%", max(1, min(1000, int(limit))))).fetchall()
        out = []
        for (rid,) in rows:
            rep = s.get_raw(rid)
            ident = s.get_raw(rep.get("created_by_ref") or "") or {}
            n = s.c.execute("SELECT COUNT(*) FROM kb_report_refs WHERE report_id=?", (rid,)).fetchone()[0]
            out.append({"id": rid, "name": rep.get("name"), "published": rep.get("published"), "source": ident.get("name"),
                        "confidence": rep.get("confidence"), "refs": n,
                        "tlp": stix.TLP_BY_ID.get((rep.get("object_marking_refs") or [""])[0])})
        return {"reports": out}


def get_report(rid: str, path=None) -> dict[str, Any]:
    _check_id(rid)
    with kb(path) as s:
        rep = s.get_raw(rid)
        if not rep or rep.get("type") != "report":
            raise LookupError("Relatório não encontrado")
        refs = [dict(r) for r in s.c.execute("SELECT ref_id, confidence, evidence, added_at FROM kb_report_refs WHERE report_id=? "
                                             "ORDER BY added_at LIMIT 2000", (rid,))]
        for r in refs:
            n = s.node(r["ref_id"])
            r["name"], r["type"] = (n["name"], n["type"]) if n else (r["ref_id"], r["ref_id"].split("--")[0])
        ident = s.get_raw(rep.get("created_by_ref") or "") or {}
        return {"report": rep, "source": ident.get("name"), "refs": refs}


def provenance(oid: str, path=None) -> dict[str, Any]:
    """'De onde veio isso?' — relatórios, fontes, datas e confiança de um objeto ou relação."""
    _check_id(oid)
    with kb(path) as s:
        node = s.node(oid)
        row = None if node else s.c.execute("SELECT * FROM kb_relationships WHERE id=?", (oid,)).fetchone()
        if not node and not row:
            raise LookupError("Objeto não encontrado na base de conhecimento")
        sources = s.sources_of(oid)
        unverified = bool(row["unverified"]) if row else False
        status = s.status_of(oid, sources, unverified=unverified)
        groups = sorted({x["source_group"] for x in sources if x.get("source_group")})
        explain = {
            "confirmado": "Sustentado por 2 ou mais fontes independentes (grupos de fontes distintos).",
            "suspeito": "Uma única fonte independente, com confiança ≥ 50.",
            "referência MITRE": "Dado de referência do MITRE ATT&CK (não é evidência do seu ambiente).",
            "não verificado": ("Alegação de criminosos (site de vazamento) — nunca é tratada como comprometimento confirmado."
                               if unverified else "Fonte única com confiança baixa ou sem fonte independente."),
            "inferido": "Relação INFERIDA por uma regra do CTI a partir de relações explícitas (abaixo). Confiança reduzida; "
                        "nunca é tratada como confirmada — valide antes de agir.",
        }[status]
        out = {"id": oid, "status": status, "explanation": explain, "independent_sources": [g for g in groups if g != "cti"],
               "sources": sources, "first_report": min((x["published"] or "" for x in sources), default=None),
               "last_report": max((x["published"] or "" for x in sources), default=None)}
        if node:
            out.update(kind="objeto", object=node)
        else:
            out.update(kind="relação", relationship=s.edge(row), source_node=s.node(row["source_ref"]), target_node=s.node(row["target_ref"]))
            if row["origin"] == "inferencia":
                from .inference import explain
                out["inference"] = explain(s, oid)
        if node and node["type"] in DECAY_TYPES:
            try:
                from .decay import state_of
                out["decay"] = state_of(s, oid)
            except Exception:  # noqa: BLE001 - decaimento é informativo
                pass
        return out


def bundle(ids: Iterable[str], include_neighbors: bool = False, path=None, include_expired: bool = False) -> dict[str, Any]:
    """Bundle STIX 2.1 válido com os objetos/relações pedidos + identidades, marcações e relatórios.
    v2.4.0: observáveis VENCIDOS pelo decaimento (e as relações que os tocam) ficam fora, salvo include_expired=True."""
    ids = [_check_id(i) for i in list(dict.fromkeys(ids))[:2000]]
    if not ids:
        raise ValueError("Informe ao menos um id")
    with kb(path) as s:
        objects: dict[str, dict] = {}
        rel_ids: set[str] = set()
        for i in ids:
            raw = s.get_raw(i)
            if not raw:
                continue
            if raw["type"] in stix.SRO_TYPES:
                rel_ids.add(i)
            elif include_expired or not _expired(s, i):
                objects[i] = raw
        if include_neighbors:
            for i in list(objects):
                for r in s.c.execute("SELECT id FROM kb_relationships WHERE source_ref=? OR target_ref=? LIMIT 300", (i, i)):
                    rel_ids.add(r[0])
        else:
            obj_ids = list(objects)
            if obj_ids:
                marks = ",".join("?" * len(obj_ids))
                rel_ids |= {r[0] for r in s.c.execute(
                    f"SELECT id FROM kb_relationships WHERE source_ref IN ({marks}) AND target_ref IN ({marks})", obj_ids + obj_ids)}
        rels = {}
        for rid in rel_ids:
            raw = s.get_raw(rid)
            if not raw:
                continue
            if not include_expired and any(_expired(s, r) for r in (raw.get("source_ref"), raw.get("target_ref"),
                                                                     raw.get("x_cti_observable_ref")) if r):
                continue
            rels[rid] = raw
            for ref in [raw.get("source_ref"), raw.get("target_ref"), raw.get("sighting_of_ref"),
                        raw.get("x_cti_observable_ref")] + list(raw.get("where_sighted_refs") or []):
                if ref and ref not in objects:
                    o = s.get_raw(ref)
                    if o:
                        objects[ref] = o
        all_ids = set(objects) | set(rels)
        reports: dict[str, dict] = {}
        for ref in list(all_ids):
            for (rid,) in s.c.execute("SELECT report_id FROM kb_report_refs WHERE ref_id=?", (ref,)):
                if rid not in reports and rid not in objects:
                    rep = s.get_raw(rid)
                    if rep:
                        reports[rid] = rep
        for rid, rep in reports.items():
            refs = [r[0] for r in s.c.execute("SELECT ref_id FROM kb_report_refs WHERE report_id=?", (rid,)) if r[0] in all_ids]
            rep["object_refs"] = refs
        for oid, o in list(objects.items()):
            if o.get("type") == "report":
                o["object_refs"] = [r[0] for r in s.c.execute("SELECT ref_id FROM kb_report_refs WHERE report_id=?", (oid,))] or [oid]
        out = list(objects.values()) + list(rels.values()) + [r for r in reports.values() if r["object_refs"]]
        while True:
            have = {o["id"] for o in out}
            missing = {o.get("created_by_ref") for o in out if o.get("created_by_ref")} - have
            found = [r for r in (s.get_raw(i) for i in missing) if r]
            if not found:
                break
            out += found
        markings = {m for o in out for m in o.get("object_marking_refs") or []}
        out += [stix.marking_definition(stix.TLP_BY_ID[m]) for m in sorted(markings) if m in stix.TLP_BY_ID]
        return {"type": "bundle", "id": new_bundle_id(), "objects": out}


# ----------------------------------------------------------------------------- matriz ATT&CK
def _attack_id(node: dict[str, Any] | None) -> str | None:
    return (node or {}).get("external_id")


def _uses(s: Store, oid: str) -> list:
    return s.c.execute("SELECT * FROM kb_relationships WHERE source_ref=? AND relationship_type IN ('uses','indicates')", (oid,)).fetchall()


def matrix(object_id: str | None = None, ioc: str | None = None, only_highlighted: bool = False, path=None) -> dict[str, Any]:
    """Técnicas ligadas ao objeto/IOC pelo grafo: evidência direta × via ator/malware (referência MITRE)."""
    with kb(path) as s:
        start = _check_id(object_id) if object_id else resolve(s, ioc or "")
        if not start or not s.node(start):
            raise LookupError("Objeto ou IOC não encontrado na base de conhecimento. Investigue o IOC ou importe o ATT&CK.")
        center = s.node(start)
        hits: dict[str, dict[str, Any]] = {}

        def add(ap_id: str, kind: str, path_desc: list[str], status: str):
            ap = s.node(ap_id)
            ext = _attack_id(ap)
            if not ap or ap["type"] != "attack-pattern" or not ext:
                return
            h = hits.setdefault(ext, {"attack_pattern_id": ap_id, "technique": ext, "name": ap["name"], "evidence": kind,
                                      "paths": [], "statuses": set()})
            if kind == "direta":
                h["evidence"] = "direta"
            h["paths"].append(" → ".join(path_desc))
            h["statuses"].add(status)

        def techniques_of(oid: str, kind: str, prefix: list[str]):
            for r in _uses(s, oid):
                tn = s.node(r["target_ref"])
                if tn and tn["type"] == "attack-pattern":
                    add(r["target_ref"], kind, prefix + [f"{r['relationship_type']} {tn.get('external_id') or tn['name']}"],
                        s.status_of(r["id"], unverified=bool(r["unverified"])))

        label = f"{center['name']} ({center['type']})"
        techniques_of(start, "direta", [label])
        via: dict[str, tuple[str, list[str]]] = {}
        if center["type"] in stix.SCO_TYPES or center["type"] in ("indicator", "vulnerability", "identity"):
            for r in s.c.execute("SELECT * FROM kb_relationships WHERE source_ref=? AND relationship_type='indicates'", (start,)):
                n = s.node(r["target_ref"])
                if n and n["type"] in SOFTWARE_TYPES | ACTOR_TYPES:
                    via[n["id"]] = (n["type"], [label, f"indicates {n['name']}"])
            for r in s.c.execute("SELECT * FROM kb_relationships WHERE target_ref=? AND relationship_type='targets'", (start,)):
                n = s.node(r["source_ref"])
                if n and n["type"] in ACTOR_TYPES:
                    via[n["id"]] = (n["type"], [label, f"alvo (alegado) de {n['name']}"])
        if center["type"] in SOFTWARE_TYPES:
            via[start] = (center["type"], [label])
        if center["type"] in ACTOR_TYPES:
            for r in s.c.execute("SELECT * FROM kb_relationships WHERE source_ref=? AND relationship_type='uses'", (start,)):
                n = s.node(r["target_ref"])
                if n and n["type"] in SOFTWARE_TYPES:
                    via[n["id"]] = (n["type"], [label, f"uses {n['name']}"])
        for vid, (vtype, pth) in list(via.items()):
            hop: list[tuple[str, str]] = []
            if vtype in SOFTWARE_TYPES:
                hop += [(r["source_ref"], "usado por") for r in s.c.execute(
                    "SELECT source_ref FROM kb_relationships WHERE target_ref=? AND relationship_type='uses'", (vid,))]
            if vtype in ACTOR_TYPES:
                hop += [(r["target_ref"], "uses") for r in s.c.execute(
                    "SELECT target_ref FROM kb_relationships WHERE source_ref=? AND relationship_type='uses'", (vid,))]
            hop += [(r["target_ref"], "attributed-to") for r in s.c.execute(
                "SELECT target_ref FROM kb_relationships WHERE source_ref=? AND relationship_type='attributed-to'", (vid,))]
            for nid, verb in hop:
                n = s.node(nid)
                if n and n["type"] in SOFTWARE_TYPES | ACTOR_TYPES and n["id"] not in via and n["id"] != start:
                    via[n["id"]] = (n["type"], pth + [f"{verb} {n['name']}"])
        for vid, (vtype, pth) in via.items():
            if vid == start:
                continue
            techniques_of(vid, "via ator/malware", pth)
        cols = attack_tactics(s)
        rows = s.c.execute("SELECT id FROM kb_objects WHERE type='attack-pattern'").fetchall()
        catalog: dict[str, dict[str, Any]] = {}
        for (aid,) in rows:
            raw = s.get_raw(aid) or {}
            ext = next((r.get("external_id") for r in raw.get("external_references") or [] if r.get("source_name") == "mitre-attack"), None)
            if ext:
                catalog[ext] = {"id": ext, "name": raw.get("name"),
                                "tactics": [p.get("phase_name") for p in raw.get("kill_chain_phases") or []
                                            if p.get("kill_chain_name") == "mitre-attack"]}
        for ext, h in hits.items():
            h["statuses"] = sorted(h["statuses"], key=lambda x: STATUS_ORDER.get(x, 9))
            h["paths"] = list(dict.fromkeys(h["paths"]))[:12]
            if ext not in catalog:
                catalog[ext] = {"id": ext, "name": h["name"], "tactics": []}
            h["tactics"] = catalog[ext]["tactics"] or (catalog.get(ext.split(".")[0], {}).get("tactics") or [])
        columns = []
        for col in cols:
            techs = []
            for ext, t in sorted(catalog.items()):
                if "." in ext or col["shortname"] not in (t["tactics"] or catalog.get(ext, {}).get("tactics") or []):
                    continue
                subs = [{"id": sx, "name": catalog[sx]["name"], "evidence": hits.get(sx, {}).get("evidence")}
                        for sx in sorted(catalog) if sx.startswith(ext + ".")]
                own = hits.get(ext, {}).get("evidence")
                sub_ev = [x["evidence"] for x in subs if x["evidence"]]
                ev = "direta" if "direta" in [own] + sub_ev else (own or (sub_ev[0] if sub_ev else None))
                if only_highlighted and not ev:
                    continue
                techs.append({"id": ext, "name": t["name"], "evidence": ev,
                              "subtechniques": [x for x in subs if x["evidence"]] if only_highlighted else subs})
            columns.append({**col, "techniques": techs})
        highlighted = sorted(hits.values(), key=lambda h: (h["evidence"] != "direta", h["technique"]))
        return {"object": center, "columns": columns, "highlighted": highlighted,
                "summary": {"direta": sum(h["evidence"] == "direta" for h in highlighted),
                            "via": sum(h["evidence"] != "direta" for h in highlighted),
                            "entities_via": [{"id": k, "type": v[0], "path": " → ".join(v[1])} for k, v in via.items() if k != start],
                            "catalog_size": len(catalog)},
                "legend": {"direta": "Evidência direta: técnica ligada ao próprio objeto/IOC por uma fonte.",
                           "via ator/malware": "Via ator/malware: técnica de referência (MITRE ATT&CK ou fonte) do malware/ator ligado ao objeto — não prova uso neste incidente."}}


def navigator_layer(data: dict[str, Any]) -> dict[str, Any]:
    """Camada do ATT&CK Navigator (formato de camada 4.5) a partir do resultado de ``matrix``."""
    obj = data["object"]
    techniques = []
    for h in data["highlighted"]:
        direct = h["evidence"] == "direta"
        for tactic in h.get("tactics") or [None]:
            item = {"techniqueID": h["technique"], "score": 100 if direct else 50, "color": "#e4572e" if direct else "#f3a712",
                    "comment": ("Evidência direta" if direct else "Via ator/malware (referência)") + ": " + "; ".join(h["paths"][:3]),
                    "enabled": True, "showSubtechniques": "." in h["technique"],
                    "metadata": [{"name": "evidência", "value": h["evidence"]},
                                 {"name": "status", "value": ", ".join(h["statuses"])}]}
            if tactic:
                item["tactic"] = tactic
            techniques.append(item)
    return {"name": f"CTI — {obj['name']}"[:120], "versions": {"attack": "16", "navigator": "5.1.0", "layer": "4.5"},
            "domain": "enterprise-attack",
            "description": f"Gerado pelo CTI v{__version__} a partir da base de conhecimento ({obj['type']} {obj['name']}). "
                           "Vermelho = evidência direta; laranja = via ator/malware (referência).",
            "filters": {"platforms": ["Windows", "Linux", "macOS", "Network", "PRE", "Containers", "IaaS", "SaaS",
                                      "Office Suite", "Identity Provider", "ESXi"]},
            "sorting": 0, "layout": {"layout": "side", "showName": True, "showID": True, "aggregateFunction": "max"},
            "hideDisabled": False, "techniques": techniques,
            "gradient": {"colors": ["#ffffff", "#f3a712", "#e4572e"], "minValue": 0, "maxValue": 100},
            "legendItems": [{"label": "Evidência direta", "color": "#e4572e"},
                            {"label": "Via ator/malware (referência)", "color": "#f3a712"}],
            "metadata": [{"name": "objeto", "value": obj["id"]}], "showTacticRowBackground": True,
            "tacticRowBackground": "#205b8f", "selectTechniquesAcrossTactics": True,
            "selectSubtechniquesWithParent": False, "selectVisibleTechniques": False}
