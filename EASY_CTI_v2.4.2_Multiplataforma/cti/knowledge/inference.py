"""Motor de inferência explicável da base de conhecimento (v2.4.0, etapa 2) — ver docs/INFERENCIA_E_DECAIMENTO.md.

Princípios:

* Regras usam **somente relações explícitas** (de fontes) como entrada — nunca outra inferência (sem encadeamento).
* Relação inferida é gravada com ``origin='inferencia'``, ``x_cti_inferred: true``, a regra e as arestas de origem,
  confiança **menor** que a das arestas de origem e situação **"inferido"** — nunca "confirmado", nem com várias fontes.
* Se já existir a mesma relação explícita (mesma origem, tipo e destino), a regra não grava nada (a evidência vence).
* Cada execução recalcula tudo: inferências cujas arestas de origem sumiram (ou cuja regra foi desligada) são removidas.
* Proveniência: relatório "Inferência — <regra>" (identidade "CTI — motor de inferência") + ``kb_inferences`` com a regra
  e as arestas de origem ("De onde veio isso?").
"""
from __future__ import annotations

import json
import os
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from . import stix
from .store import kb

INFER_ORIGIN = "inferencia"
GROUP_TYPES = ("intrusion-set", "threat-actor")
OBS_TYPES = tuple(sorted(stix.SCO_TYPES - {"software"}))

SCHEMA = """
CREATE TABLE IF NOT EXISTS kb_inferences (rel_id TEXT PRIMARY KEY, rule_id TEXT NOT NULL, source_edges_json TEXT NOT NULL,
 explanation TEXT NOT NULL, derived_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS inference_rules (rule_id TEXT PRIMARY KEY, enabled INTEGER NOT NULL, updated_at TEXT NOT NULL,
 actor TEXT);
CREATE TABLE IF NOT EXISTS inference_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, started_at TEXT NOT NULL, finished_at TEXT,
 trigger TEXT NOT NULL, created INTEGER NOT NULL DEFAULT 0, kept INTEGER NOT NULL DEFAULT 0, removed INTEGER NOT NULL DEFAULT 0,
 skipped_explicit INTEGER NOT NULL DEFAULT 0, detail_json TEXT NOT NULL DEFAULT '{}');
"""


def _int_env(name: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(os.getenv(name, str(default)))))
    except ValueError:
        return default


def _float_env(name: str, default: float, lo: float, hi: float) -> float:
    try:
        return max(lo, min(hi, float(os.getenv(name, str(default)).replace(",", "."))))
    except ValueError:
        return default


RULES: dict[str, dict[str, Any]] = {
    "ioc-grupo-via-malware": {
        "name": "IOC → grupo via malware",
        "description": "Observável X `indicates` malware M (explícito) e M é usado por / atribuído a um grupo ou ator G "
                       "(explícito) ⇒ X `related-to` G (inferido).",
        "relationship_type": "related-to", "factor": 0.6, "cap": 60, "default": True},
    "grupo-setor-pais": {
        "name": "Grupo → setor/país pelas vítimas",
        "description": "Grupo G `targets` vítimas (ransomware.live, alegações) de um mesmo setor ou país, em pelo menos N "
                       "vítimas ⇒ G `targets` setor/país (inferido; base em alegações não verificadas).",
        "relationship_type": "targets", "factor": 1.0, "cap": 30, "default": True},
    "ioc-setor-pais": {
        "name": "IOC → setor/país (via grupo)",
        "description": "Observável X ligado explicitamente ao grupo G (ou a malware usado por G) e G alega vítimas de um "
                       "setor/país em pelo menos N vítimas ⇒ X `related-to` setor/país (inferido).",
        "relationship_type": "related-to", "factor": 1.0, "cap": 25, "default": True},
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _schema(s) -> None:
    s.c.executescript(SCHEMA)


def settings() -> dict[str, Any]:
    return {"min_victims": _int_env("CTI_INFERENCE_MIN_VICTIMS", 2, 1, 100),
            "interval_minutes": _int_env("CTI_INFERENCE_INTERVAL_MINUTES", 360, 0, 10080),
            "factor": _float_env("CTI_INFERENCE_CONFIDENCE_FACTOR", 0.6, 0.1, 0.9)}


def rules_state(s=None) -> list[dict[str, Any]]:
    def go(st):
        _schema(st)
        en = {r[0]: (bool(r[1]), r[2], r[3]) for r in st.c.execute("SELECT rule_id, enabled, updated_at, actor FROM inference_rules")}
        counts = {r[0]: r[1] for r in st.c.execute("SELECT rule_id, COUNT(*) FROM kb_inferences GROUP BY rule_id")}
        out = []
        for rid, r in RULES.items():
            e = en.get(rid)
            out.append({"id": rid, "name": r["name"], "description": r["description"], "relationship_type": r["relationship_type"],
                        "enabled": e[0] if e else r["default"], "updated_at": e[1] if e else None, "updated_by": e[2] if e else None,
                        "max_confidence": r["cap"], "inferences": counts.get(rid, 0)})
        return out
    if s is not None:
        return go(s)
    with kb() as st:
        return go(st)


def set_rule(rule_id: str, enabled: bool, actor: str | None = None) -> dict[str, Any]:
    if rule_id not in RULES:
        raise LookupError("Regra de inferência desconhecida.")
    with kb() as s:
        _schema(s)
        s.c.execute("INSERT INTO inference_rules(rule_id,enabled,updated_at,actor) VALUES (?,?,?,?) ON CONFLICT(rule_id) DO UPDATE SET "
                    "enabled=excluded.enabled, updated_at=excluded.updated_at, actor=excluded.actor",
                    (rule_id, int(bool(enabled)), _now(), (actor or "")[:64] or None))
    res = run(trigger=f"regra {'ligada' if enabled else 'desligada'}: {rule_id}")
    return {"rule": next(r for r in rules_state() if r["id"] == rule_id), "run": res}


# ----------------------------------------------------------------------------- leitura das arestas explícitas
def _explicit(s) -> list[dict[str, Any]]:
    rows = s.c.execute("SELECT r.id, r.relationship_type, r.source_ref, r.target_ref, r.confidence, r.unverified, "
                       "so.type AS st, tg.type AS tt FROM kb_relationships r JOIN kb_objects so ON so.id=r.source_ref "
                       "JOIN kb_objects tg ON tg.id=r.target_ref WHERE r.type='relationship' AND r.origin <> ?", (INFER_ORIGIN,))
    return [dict(r) for r in rows]


def _victim(s, oid: str) -> dict[str, Any]:
    raw = s.get_raw(oid) or {}
    return {"sectors": [str(x).strip() for x in raw.get("sectors") or [] if str(x).strip()], "country": raw.get("x_cti_country")}


def _class_identity(s, kind: str, value: str, ident: str) -> str:
    name = f"Setor: {value}" if kind == "setor" else f"País: {value}"
    oid = stix.stable_id("identity", "classe", kind, value.lower())
    obj = {"type": "identity", "id": oid, "name": name, "identity_class": "class", "created_by_ref": ident,
           "description": f"{'Setor' if kind == 'setor' else 'País'} agregado pelo motor de inferência a partir de vítimas alegadas."}
    if kind == "setor":
        obj["sectors"] = [value]
    else:
        obj["x_cti_country"] = value
    s.upsert_object(obj, origin=INFER_ORIGIN, confidence=30)
    return oid


def derive(s, enabled: set[str], min_victims: int, factor: float) -> dict[tuple[str, str, str], dict[str, Any]]:
    """(origem, tipo, destino) → {regra, confiança, arestas de origem, explicação}. Só arestas explícitas como entrada."""
    edges = _explicit(s)
    out: dict[tuple[str, str, str], dict[str, Any]] = {}
    names: dict[str, str] = {}

    def nm(oid: str) -> str:
        if oid not in names:
            r = s.c.execute("SELECT name FROM kb_objects WHERE id=?", (oid,)).fetchone()
            n = (r[0] if r else oid) or oid
            names[oid] = n if len(n) <= 48 else n[:22] + "…" + n[-12:]
        return names[oid]
    indicates = defaultdict(list)       # malware → [(obs, edge)]
    group_malware = defaultdict(list)   # malware → [(grupo, edge)]
    obs_group = defaultdict(list)       # grupo → [(obs, edge)] (ligação explícita direta)
    victims = defaultdict(list)         # grupo → [(vítima, edge)]
    for e in edges:
        rt, st, tt = e["relationship_type"], e["st"], e["tt"]
        if rt == "indicates" and st in OBS_TYPES and tt == "malware":
            indicates[e["target_ref"]].append((e["source_ref"], e))
        elif rt == "uses" and st in GROUP_TYPES and tt == "malware":
            group_malware[e["target_ref"]].append((e["source_ref"], e))
        elif rt == "attributed-to" and st == "malware" and tt in GROUP_TYPES:
            group_malware[e["source_ref"]].append((e["target_ref"], e))
        elif rt in ("indicates", "related-to") and st in OBS_TYPES and tt in GROUP_TYPES:
            obs_group[e["target_ref"]].append((e["source_ref"], e))
        elif rt == "targets" and st in GROUP_TYPES + ("malware",) and tt == "identity":
            victims[e["source_ref"]].append((e["target_ref"], e))

    def put(rule: str, src: str, tgt: str, conf: int, sources: list[dict], why: str):
        if rule not in enabled or src == tgt:
            return
        r = RULES[rule]
        key = (src, r["relationship_type"], tgt)
        cur = out.get(key)
        conf = int(max(1, min(r["cap"], conf)))
        if cur and cur["confidence"] >= conf:
            cur["source_edges"] = sorted(set(cur["source_edges"]) | {x["id"] for x in sources})
            return
        out[key] = {"rule": rule, "confidence": conf, "source_edges": sorted({x["id"] for x in sources}), "explanation": why}

    # 1) IOC → grupo via malware
    for mal, obs_list in indicates.items():
        for grp, ge in group_malware.get(mal, []):
            for obs, oe in obs_list:
                c = round(min(oe["confidence"] or 0, ge["confidence"] or 0) * factor)
                link = f"{nm(grp)} uses {nm(mal)}" if ge["relationship_type"] == "uses" else f"{nm(mal)} attributed-to {nm(grp)}"
                put("ioc-grupo-via-malware", obs, grp, c, [oe, ge],
                    f"{nm(obs)} indicates {nm(mal)} + {link}: o observável indica um malware ligado ao grupo/ator; "
                    "não prova que este grupo usou este IOC.")
    # 2) e 3) setor/país pelas vítimas alegadas
    ident = None
    for grp, vlist in victims.items():
        agg: dict[tuple[str, str], list[dict]] = defaultdict(list)
        for vid, ve in vlist:
            v = _victim(s, vid)
            for sec in v["sectors"]:
                agg[("setor", sec)].append(ve)
            if v["country"]:
                agg[("pais", str(v["country"]).upper())].append(ve)
        for (kind, value), ves in agg.items():
            if len(ves) < min_victims:
                continue
            if ident is None:
                ident = s.source_identity("inferencia")
            cls = _class_identity(s, kind, value, ident)
            label = f"{'setor' if kind == 'setor' else 'país'} {value}"
            put("grupo-setor-pais", grp, cls, 30, ves,
                f"{nm(grp)}: {len(ves)} vítima(s) alegada(s) do {label} (ransomware.live/fonte) — alegações de criminosos, não verificadas.")
            linked = list(obs_group.get(grp, []))
            for mal, gl in group_malware.items():
                for g2, ge in gl:
                    if g2 == grp:
                        linked += [(o, oe, ge) for o, oe in indicates.get(mal, [])]
            for item in linked:
                obs, oe = item[0], item[1]
                extra = [item[2]] if len(item) > 2 else []
                put("ioc-setor-pais", obs, cls, 25, [oe, *extra, *ves[:20]],
                    f"{nm(obs)} ligado a {nm(grp)}, que alega {len(ves)} vítima(s) do {label}: contexto de alvo, não evidência de ataque.")
    return out


# ----------------------------------------------------------------------------- execução
_lock = threading.Lock()


def run(trigger: str = "sob demanda") -> dict[str, Any]:
    """Recalcula todas as inferências (idempotente). Retorna contagens criadas/mantidas/removidas."""
    with _lock:
        cfg = settings()
        with kb() as s:
            _schema(s)
            started = _now()
            enabled = {r["id"] for r in rules_state(s) if r["enabled"]}
            derived = derive(s, enabled, cfg["min_victims"], cfg["factor"])
            existing = {r[0]: r[1] for r in s.c.execute("SELECT rel_id, rule_id FROM kb_inferences")}
            created = kept = skipped = 0
            keep_ids: set[str] = set()
            reports: dict[str, str] = {}
            for (src, rt, tgt), d in derived.items():
                rid = stix.stable_id("relationship", src, rt, tgt)
                row = s.c.execute("SELECT origin FROM kb_relationships WHERE id=?", (rid,)).fetchone()
                if row and row[0] != INFER_ORIGIN:
                    skipped += 1  # a mesma relação já existe com evidência explícita
                    continue
                rule = d["rule"]
                if rule not in reports:
                    reports[rule] = s.report(("inferencia", rule), f"Inferência — {RULES[rule]['name']}", "inferencia",
                                             published=started, confidence=RULES[rule]["cap"], origin=INFER_ORIGIN,
                                             description=RULES[rule]["description"], labels=["threat-report"])
                if row:
                    # recalcula a confiança/arestas; relate() nunca reduz a confiança, então regravamos o dado
                    s.c.execute("DELETE FROM kb_relationships WHERE id=? AND origin=?", (rid, INFER_ORIGIN))
                    kept += 1
                else:
                    created += 1
                s.relate(src, rt, tgt, reports[rule], d["confidence"], f"Regra {rule}: {d['explanation']}"[:900], INFER_ORIGIN,
                         rid=rid, extra={"x_cti_inferred": True, "x_cti_rule": rule, "x_cti_source_edges": d["source_edges"][:50],
                                         "description": d["explanation"][:600]})
                s.c.execute("INSERT INTO kb_inferences(rel_id,rule_id,source_edges_json,explanation,derived_at) VALUES (?,?,?,?,?) "
                            "ON CONFLICT(rel_id) DO UPDATE SET rule_id=excluded.rule_id, source_edges_json=excluded.source_edges_json, "
                            "explanation=excluded.explanation, derived_at=excluded.derived_at",
                            (rid, rule, json.dumps(d["source_edges"][:200]), d["explanation"][:900], started))
                keep_ids.add(rid)
            removed = 0
            for rid in set(existing) - keep_ids:
                s.c.execute("DELETE FROM kb_relationships WHERE id=? AND origin=?", (rid, INFER_ORIGIN))
                s.c.execute("DELETE FROM kb_report_refs WHERE ref_id=?", (rid,))
                s.c.execute("DELETE FROM kb_inferences WHERE rel_id=?", (rid,))
                removed += 1
            by_rule = defaultdict(int)
            for d in derived.values():
                by_rule[d["rule"]] += 1
            res = {"started_at": started, "finished_at": _now(), "trigger": trigger[:80], "created": created, "kept": kept,
                   "removed": removed, "skipped_explicit": skipped, "total": len(keep_ids), "by_rule": dict(by_rule),
                   "enabled_rules": sorted(enabled)}
            s.c.execute("INSERT INTO inference_runs(started_at,finished_at,trigger,created,kept,removed,skipped_explicit,detail_json) "
                        "VALUES (?,?,?,?,?,?,?,?)", (started, res["finished_at"], res["trigger"], created, kept, removed, skipped,
                                                     json.dumps({"by_rule": res["by_rule"], "enabled": res["enabled_rules"]})))
            return res


def runs(limit: int = 20) -> list[dict[str, Any]]:
    with kb() as s:
        _schema(s)
        rows = s.c.execute("SELECT * FROM inference_runs ORDER BY id DESC LIMIT ?", (max(1, min(200, int(limit))),)).fetchall()
        return [{**{k: r[k] for k in r.keys() if k != "detail_json"}, **json.loads(r["detail_json"] or "{}")} for r in rows]


def inferred_edges(rule: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
    with kb() as s:
        _schema(s)
        sql = ("SELECT r.*, i.rule_id, i.source_edges_json, i.explanation FROM kb_relationships r JOIN kb_inferences i ON i.rel_id=r.id")
        args: list[Any] = []
        if rule:
            sql += " WHERE i.rule_id=?"
            args.append(rule)
        sql += " ORDER BY r.confidence DESC, r.id LIMIT ?"
        out = []
        for r in s.c.execute(sql, args + [max(1, min(2000, int(limit)))]).fetchall():
            e = s.edge(r)
            src, tgt = s.node(r["source_ref"]) or {}, s.node(r["target_ref"]) or {}
            out.append({**e, "rule": r["rule_id"], "rule_name": RULES.get(r["rule_id"], {}).get("name"),
                        "explanation": r["explanation"], "source_edges": json.loads(r["source_edges_json"]),
                        "source_name": src.get("name"), "source_type": src.get("type"), "target_name": tgt.get("name"),
                        "target_type": tgt.get("type")})
        return out


def explain(s, rel_id: str) -> dict[str, Any] | None:
    """Regra e arestas de origem de uma relação inferida (para a proveniência)."""
    try:
        _schema(s)
        row = s.c.execute("SELECT rule_id, source_edges_json, explanation, derived_at FROM kb_inferences WHERE rel_id=?", (rel_id,)).fetchone()
    except Exception:  # noqa: BLE001
        return None
    if not row:
        return None
    srcs = []
    for eid in json.loads(row[1])[:30]:
        r = s.c.execute("SELECT * FROM kb_relationships WHERE id=?", (eid,)).fetchone()
        if r:
            e = s.edge(r)
            e["source_name"] = (s.node(r["source_ref"]) or {}).get("name")
            e["target_name"] = (s.node(r["target_ref"]) or {}).get("name")
            srcs.append(e)
    return {"rule": row[0], "rule_name": RULES.get(row[0], {}).get("name"), "rule_description": RULES.get(row[0], {}).get("description"),
            "explanation": row[2], "derived_at": row[3], "source_edges": srcs}


# ----------------------------------------------------------------------------- agendamento (inferência + decaimento)
_sched = {"thread": None}


def start_scheduler() -> None:
    minutes = settings()["interval_minutes"]
    if not minutes or _sched["thread"]:
        return

    def loop():
        while True:
            time.sleep(minutes * 60)
            try:
                run(trigger="agendado")
                from .decay import refresh
                refresh()
            except Exception:  # noqa: BLE001 - o agendador nunca derruba a API
                pass
    t = threading.Thread(target=loop, name="cti-inference", daemon=True)
    _sched["thread"] = t
    t.start()
