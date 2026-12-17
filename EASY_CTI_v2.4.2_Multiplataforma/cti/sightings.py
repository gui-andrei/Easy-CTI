"""Avistamentos do ambiente (v2.4.0, etapa 3): alertas do CrowdStrike Falcon e do indexador do Wazuh → ``sighting`` STIX.

Só IOCs **já conhecidos** da base de conhecimento viram avistamento (alertas sem correspondência são apenas contados).
Cada avistamento liga o observável ao host onde foi visto (identidade ``system`` com o nome do host **como devolvido**
pela fonte — se a fonte já anonimiza, o CTI mantém assim) e, pelo grafo, ao malware/grupo relacionados. O avistamento
revaloriza o IOC no decaimento. Os hosts internos nunca saem pelo servidor TAXII.
"""
from __future__ import annotations

import json
import re
from typing import Any

from .knowledge import stix
from .knowledge.store import kb

SOURCE_LABEL = {"falcon": "CrowdStrike Falcon", "wazuh": "Wazuh", "correlacao": "Correlação (arquivo)"}
CONTEXT_TYPES = ("malware", "intrusion-set", "threat-actor", "campaign", "tool")


def _host(value: Any) -> str:
    h = re.sub(r"[\x00-\x1f<>\"']", "", str(value or "")).strip()[:120]
    return h or "host não informado"


def known(store, ioc_type: str, value: str) -> str | None:
    try:
        sco_type, props = stix.sco_props(ioc_type, value)
    except ValueError:
        return None
    if sco_type == "file":
        return store.find_alias(f"hash:{next(iter(props['hashes'].values()))}")
    return store.find_alias(f"value:{sco_type}:{str(props['value']).lower()}")


def record(source: str, items: list[dict[str, Any]], window: str = "") -> dict[str, Any]:
    """items: [{type, value, host, count, first_seen, last_seen, evidence, alert_ids}] (somente IOCs conhecidos são gravados)."""
    assert source in ("falcon", "wazuh")
    when = stix.now()
    out, unknown, notified = [], 0, []
    with kb() as s:
        rep = None
        for it in items:
            oid = known(s, it["type"], it["value"])
            if not oid:
                unknown += 1
                continue
            if rep is None:
                rep = s.report((source, "alertas", when[:16]), f"Alertas do {SOURCE_LABEL[source]} — {when[:16].replace('T', ' ')} UTC",
                               source, when, confidence=85, labels=["observed-data"], origin=source,
                               description=f"Importação somente leitura de alertas ({window or 'janela limitada'}). IOCs conhecidos avistados no ambiente.")
            host = _host(it.get("host"))
            where = s.upsert_object({"type": "identity", "id": stix.stable_id("identity", "host", source, host.lower()),
                                     "name": f"Host {host}", "identity_class": "system", "x_cti_host": host, "x_cti_source": source,
                                     "created_by_ref": s.source_identity(source)}, origin=source, confidence=100)
            s.link(rep, oid, 85, f"{it.get('count', 1)} alerta(s) no {SOURCE_LABEL[source]}")
            s.link(rep, where, 100, "host do alerta")
            fs, ls = it.get("first_seen") or when, it.get("last_seen") or it.get("first_seen") or when
            sid = s.sighting(oid, where, rep, int(it.get("count") or 1), fs, ls, str(it.get("evidence") or "")[:400], 85, origin=source,
                             extra={"x_cti_source": source, "x_cti_host": host, "x_cti_alert_ids": [str(a)[:120] for a in (it.get("alert_ids") or [])][:20]})
            out.append(sid)
            notified.append(it)
    if out:
        try:
            from .knowledge import decay
            decay.refresh()
        except Exception:  # noqa: BLE001
            pass
        from . import notify  # v2.4.0: avistamento de IOC conhecido → notify (só se o administrador ligou o evento)
        notify.emit_safe("sighting", [{"key": sid, "title": f"IOC conhecido avistado ({it.get('type')})", "asset": _host(it.get("host")),
                                       "source": SOURCE_LABEL[source], "severity": "alto", "tlp": "TLP:AMBER"}
                                      for sid, it in zip(out, notified)], SOURCE_LABEL[source])
    return {"sightings": len(out), "unknown": unknown, "report_id": rep, "ids": out}


def _context(s, oid: str) -> list[dict[str, str]]:
    ids = {oid}
    for (src,) in s.c.execute("SELECT source_ref FROM kb_relationships WHERE relationship_type='based-on' AND target_ref=?", (oid,)):
        ids.add(src)
    found: dict[str, dict[str, str]] = {}
    q = ",".join("?" * len(ids))
    for src, tgt, rt, unv in s.c.execute(f"SELECT source_ref, target_ref, relationship_type, unverified FROM kb_relationships WHERE type='relationship' "
                                         f"AND (source_ref IN ({q}) OR target_ref IN ({q}))", (*ids, *ids)):
        other = tgt if src in ids else src
        row = s.c.execute("SELECT type, name FROM kb_objects WHERE id=?", (other,)).fetchone()
        if row and row[0] in CONTEXT_TYPES:
            found[other] = {"id": other, "type": row[0], "name": row[1], "via": rt}
            for src2, tgt2, rt2 in s.c.execute("SELECT source_ref, target_ref, relationship_type FROM kb_relationships WHERE type='relationship' "
                                               "AND source_ref=? AND relationship_type IN ('attributed-to','uses','related-to')", (other,)):
                r2 = s.c.execute("SELECT type, name FROM kb_objects WHERE id=?", (tgt2,)).fetchone()
                if r2 and r2[0] in ("intrusion-set", "threat-actor", "campaign") and tgt2 not in found:
                    found[tgt2] = {"id": tgt2, "type": r2[0], "name": r2[1], "via": f"{rt} → {rt2}"}
    return list(found.values())[:8]


def listing(source: str | None = None, limit: int = 200) -> dict[str, Any]:
    srcs = [source] if source in ("falcon", "wazuh", "correlacao") else ["falcon", "wazuh", "correlacao"]
    with kb() as s:
        rows = s.c.execute(f"SELECT id, source_ref, target_ref, origin, first_seen, last_seen, data_json FROM kb_relationships WHERE type='sighting' "
                           f"AND origin IN ({','.join('?' * len(srcs))}) ORDER BY last_seen DESC LIMIT ?", (*srcs, max(1, min(2000, int(limit))))).fetchall()
        items = []
        for r in rows:
            data = json.loads(r["data_json"])
            obs = s.c.execute("SELECT type, name FROM kb_objects WHERE id=?", (r["source_ref"],)).fetchone()
            host = s.c.execute("SELECT name FROM kb_objects WHERE id=?", (r["target_ref"],)).fetchone()
            items.append({"id": r["id"], "source": r["origin"], "source_label": SOURCE_LABEL.get(r["origin"], r["origin"]),
                          "observable_id": r["source_ref"], "observable_type": obs[0] if obs else None, "value": obs[1] if obs else r["source_ref"],
                          "host": data.get("x_cti_host") or (host[0] if host else ""), "host_id": r["target_ref"], "count": data.get("count"),
                          "first_seen": r["first_seen"], "last_seen": r["last_seen"], "evidence": data.get("description", ""),
                          "alert_ids": data.get("x_cti_alert_ids") or [], "context": _context(s, r["source_ref"])})
    by = {k: sum(1 for i in items if i["source"] == k) for k in srcs}
    return {"count": len(items), "by_source": by, "items": items}
