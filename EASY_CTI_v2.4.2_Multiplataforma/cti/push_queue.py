"""Fila de envio de IOCs ao CrowdStrike Falcon e ao Wazuh (v2.4.0, etapa 3) — “Fila de envio”.

Nada é enviado, bloqueado ou removido automaticamente:

1. **Propor** (analista ou administrador): IOCs ATIVOS do decaimento viram itens ``proposto`` (por IOC).
2. **Aprovar/rejeitar** (somente administrador, item a item). ``prevent`` no Falcon exige confirmação explícita
   adicional e só vale para hashes.
3. **Prévia (dry-run)**: mostra as requisições exatas que seriam feitas (sem credenciais), nada é enviado.
4. **Enviar aprovados** (administrador): só itens ``aprovado``; resultado por item (``enviado``/``falhou``).
5. **Revisão de validade**: IOCs enviados que venceram no decaimento geram **propostas de remoção** (e IOCs
   revalorizados, propostas de atualização da validade no Falcon) — que passam pela mesma aprovação. Sem exclusões
   silenciosas.

A fila fica no SQLite local (dados operacionais). Cada decisão é auditada.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from . import falcon, intstate, wazuh
from .db import connection, utcnow

TARGETS = {"falcon": "CrowdStrike Falcon", "wazuh": "Wazuh (listas CDB)"}
OPS = {"add": "incluir", "update": "atualizar validade", "remove": "remover"}
STATUSES = ("proposto", "aprovado", "rejeitado", "enviado", "falhou", "concluido")
SCHEMA = """
CREATE TABLE IF NOT EXISTS push_queue (id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT NOT NULL, op TEXT NOT NULL,
 observable_id TEXT NOT NULL, ioc_type TEXT NOT NULL, ioc_kind TEXT NOT NULL, value TEXT NOT NULL, action TEXT NOT NULL,
 severity TEXT, expiration TEXT, score REAL, status TEXT NOT NULL, reason TEXT, proposed_by TEXT, proposed_at TEXT NOT NULL,
 decided_by TEXT, decided_at TEXT, decision_note TEXT, sent_at TEXT, remote_id TEXT, error TEXT, parent_id INTEGER);
CREATE INDEX IF NOT EXISTS push_queue_t ON push_queue(target, status);
"""


def _conn():
    return connection()


def _row(r) -> dict[str, Any]:
    d = dict(r)
    d["target_label"], d["op_label"] = TARGETS.get(d["target"], d["target"]), OPS.get(d["op"], d["op"])
    d["needs_strong_approval"] = d["action"] == "prevent"
    return d


def _kind(target: str, ioc_type: str, value: str) -> tuple[str | None, str]:
    if target == "falcon":
        k = falcon.falcon_type(ioc_type, value)
        return k, "" if k else ("o Falcon não aceita este tipo na IOC Management (URL, e-mail e SHA-1 não são suportados)")
    if ioc_type in wazuh.LIST_TYPES:
        return wazuh.list_name(ioc_type), ""
    return None, "tipo sem lista CDB"


def _active() -> dict[str, dict[str, Any]]:
    from .knowledge import decay
    return {i["id"]: i for i in decay.listing("ativo", limit=5000)["items"]}


def candidates(target: str) -> dict[str, Any]:
    if target not in TARGETS:
        raise ValueError("Destino inválido (falcon ou wazuh).")
    with _conn() as c:
        c.executescript(SCHEMA)
        busy = {r[0] for r in c.execute("SELECT observable_id FROM push_queue WHERE target=? AND op='add' AND status IN ('proposto','aprovado','enviado')",
                                        (target,))}
    items, unsupported = [], 0
    for i in _active().values():
        kind, why = _kind(target, i["type"], i["value"])
        if not kind:
            unsupported += 1
            continue
        if i["id"] in busy:
            continue
        items.append({"observable_id": i["id"], "type": i["type"], "value": i["value"], "kind": kind, "score": i["current_score"],
                      "severity": falcon.severity(i["current_score"]), "expiration": i["valid_until"]})
    items.sort(key=lambda x: -x["score"])
    return {"target": target, "count": len(items), "unsupported": unsupported, "items": items[:500]}


def propose(target: str, observable_ids: list[str], action: str = "", actor: str | None = None, reason: str = "") -> dict[str, Any]:
    if target not in TARGETS:
        raise ValueError("Destino inválido (falcon ou wazuh).")
    action = action or (falcon.settings()["default_action"] if target == "falcon" else "lista")
    if target == "falcon" and action not in ("detect", "prevent", "no_action"):
        raise ValueError("Ação do Falcon inválida (detect, prevent ou no_action).")
    if not observable_ids:
        raise ValueError("Escolha ao menos um IOC.")
    active = _active()
    created, skipped = [], []
    with _conn() as c:
        c.executescript(SCHEMA)
        for oid in observable_ids[:500]:
            i = active.get(oid)
            if not i:
                skipped.append({"id": oid, "reason": "IOC não está ativo (vencido, sem score ou inexistente)"})
                continue
            kind, why = _kind(target, i["type"], i["value"])
            if not kind:
                skipped.append({"id": oid, "reason": why})
                continue
            if target == "falcon" and action == "prevent" and kind not in falcon.HASH_TYPES:
                skipped.append({"id": oid, "reason": "prevent só é aceito para hashes (MD5/SHA-256); use detect"})
                continue
            if c.execute("SELECT 1 FROM push_queue WHERE target=? AND op='add' AND observable_id=? AND status IN ('proposto','aprovado','enviado')",
                         (target, oid)).fetchone():
                skipped.append({"id": oid, "reason": "já está na fila ou já foi enviado"})
                continue
            cur = c.execute("INSERT INTO push_queue(target,op,observable_id,ioc_type,ioc_kind,value,action,severity,expiration,score,status,reason,"
                            "proposed_by,proposed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            (target, "add", oid, i["type"], kind, i["value"], action, falcon.severity(i["current_score"]), i["valid_until"],
                             i["current_score"], "proposto", reason[:300] or "proposto pelo analista", actor, utcnow()))
            created.append(cur.lastrowid)
    return {"created": created, "skipped": skipped}


def listing(target: str | None = None, status: str | None = None, limit: int = 500) -> dict[str, Any]:
    with _conn() as c:
        c.executescript(SCHEMA)
        sql, args = "SELECT * FROM push_queue WHERE 1=1", []
        if target:
            sql += " AND target=?"
            args.append(target)
        if status:
            if status not in STATUSES:
                raise ValueError("Situação inválida.")
            sql += " AND status=?"
            args.append(status)
        sql += " ORDER BY CASE status WHEN 'proposto' THEN 0 WHEN 'aprovado' THEN 1 WHEN 'falhou' THEN 2 ELSE 3 END, id DESC LIMIT ?"
        args.append(max(1, min(5000, int(limit))))
        items = [_row(r) for r in c.execute(sql, args)]
        counts = {k: v for k, v in c.execute("SELECT status, COUNT(*) FROM push_queue" + (" WHERE target=?" if target else "") + " GROUP BY status",
                                             ([target] if target else []))}
    return {"count": len(items), "counts": counts, "items": items}


def _get(c, qid: int):
    r = c.execute("SELECT * FROM push_queue WHERE id=?", (int(qid),)).fetchone()
    if not r:
        raise LookupError("Item da fila não encontrado.")
    return r


def approve(qid: int, actor: str | None, confirm_prevent: bool = False, note: str = "") -> dict[str, Any]:
    with _conn() as c:
        c.executescript(SCHEMA)
        r = _get(c, qid)
        if r["status"] not in ("proposto", "falhou"):
            raise PermissionError(f"Só itens propostos (ou que falharam) podem ser aprovados — situação atual: {r['status']}.")
        if r["action"] == "prevent" and not confirm_prevent:
            raise PermissionError("Ação prevent bloqueia a execução nos hosts: marque a confirmação explícita para aprovar este IOC.")
        c.execute("UPDATE push_queue SET status='aprovado', decided_by=?, decided_at=?, decision_note=?, error=NULL WHERE id=?",
                  (actor, utcnow(), note[:300], int(qid)))
        return _row(_get(c, qid))


def reject(qid: int, actor: str | None, note: str = "") -> dict[str, Any]:
    with _conn() as c:
        c.executescript(SCHEMA)
        r = _get(c, qid)
        if r["status"] not in ("proposto", "aprovado", "falhou"):
            raise PermissionError(f"Item na situação {r['status']} não pode ser rejeitado.")
        c.execute("UPDATE push_queue SET status='rejeitado', decided_by=?, decided_at=?, decision_note=? WHERE id=?",
                  (actor, utcnow(), note[:300] or "rejeitado", int(qid)))
        return _row(_get(c, qid))


def _items(target: str, ids: list[int] | None, statuses: tuple[str, ...]) -> list[dict[str, Any]]:
    with _conn() as c:
        c.executescript(SCHEMA)
        sql = f"SELECT * FROM push_queue WHERE target=? AND status IN ({','.join('?' * len(statuses))})"
        args: list[Any] = [target, *statuses]
        if ids:
            sql += f" AND id IN ({','.join('?' * len(ids))})"
            args += [int(i) for i in ids]
        return [_row(r) for r in c.execute(sql + " ORDER BY id", args)]


def _wazuh_current(extra: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Conteúdo resultante de cada lista CDB: enviados (inclusões) + aprovados agora − remoções aprovadas agora."""
    with _conn() as c:
        c.executescript(SCHEMA)
        sent = [_row(r) for r in c.execute("SELECT * FROM push_queue WHERE target='wazuh' AND op='add' AND status='enviado'")]
    removed = {i["observable_id"] for i in extra if i["op"] == "remove"}
    cur: dict[str, list[dict[str, Any]]] = {}
    for i in sent + [i for i in extra if i["op"] == "add"]:
        if i["observable_id"] in removed:
            continue
        cur.setdefault(i["ioc_type"], [])
        if all(e["value"] != i["value"] for e in cur[i["ioc_type"]]):
            cur[i["ioc_type"]].append({"value": i["value"], "label": f"cti-score-{int(i['score'] or 0)}"})
    for t in {i["ioc_type"] for i in extra}:
        cur.setdefault(t, [])
    return cur


def dry_run(target: str, ids: list[int] | None = None) -> dict[str, Any]:
    if target not in TARGETS:
        raise ValueError("Destino inválido.")
    items = _items(target, ids, ("aprovado",) if not ids else ("proposto", "aprovado", "falhou"))
    if not items:
        return {"target": target, "items": 0, "requests": [], "note": "Nada aprovado para enviar. Aprove itens (ou selecione itens propostos para a prévia)."}
    reqs = falcon.build_requests(items) if target == "falcon" else wazuh.build_requests(items, _wazuh_current(items))
    note = ("Prévia: nada foi enviado. Credenciais nunca aparecem aqui."
            + (" Depois de enviar, as listas CDB só valem após reiniciar o manager do Wazuh (não automático)." if target == "wazuh" else ""))
    return {"target": target, "items": len(items), "ids": [i["id"] for i in items], "requests": reqs, "note": note}


def send(target: str, actor: str | None, session=None) -> dict[str, Any]:
    items = _items(target, None, ("aprovado",))
    if not items:
        raise PermissionError("Nenhum item aprovado para enviar.")
    try:
        res = falcon.push(items, session=session) if target == "falcon" else wazuh.push(items, _wazuh_current(items), session=session)
    except (falcon.FalconError, wazuh.WazuhError) as exc:
        intstate.mark(target, "push", False, None, str(exc))
        raise PermissionError(str(exc)) from None
    ok = 0
    with _conn() as c:
        for i in items:
            r = res.get(i["id"]) or {"ok": False, "error": "sem resultado"}
            if r["ok"]:
                ok += 1
                status = "enviado" if i["op"] == "add" else "concluido"
                c.execute("UPDATE push_queue SET status=?, sent_at=?, remote_id=COALESCE(?, remote_id), error=NULL WHERE id=?",
                          (status, utcnow(), r.get("remote_id"), i["id"]))
                if i["op"] == "remove" and i.get("parent_id"):
                    c.execute("UPDATE push_queue SET status='concluido', decision_note=COALESCE(decision_note,'') || ' · removido do destino' WHERE id=?",
                              (i["parent_id"],))
                if i["op"] == "update" and i.get("parent_id"):
                    c.execute("UPDATE push_queue SET expiration=? WHERE id=?", (i["expiration"], i["parent_id"]))
            else:
                c.execute("UPDATE push_queue SET status='falhou', error=? WHERE id=?", (str(r.get("error"))[:300], i["id"]))
    intstate.mark(target, "push", ok == len(items), {"sent": ok, "failed": len(items) - ok}, None if ok == len(items) else "parte dos itens falhou")
    return {"target": target, "sent": ok, "failed": len(items) - ok, "results": {str(k): v for k, v in res.items()},
            "restart_required": target == "wazuh"}


def expiry_review(actor: str | None = "sistema") -> dict[str, Any]:
    """Propõe remoção dos IOCs enviados que venceram e atualização da validade dos revalorizados (Falcon)."""
    from .knowledge import decay
    states = {i["id"]: i for i in decay.listing("todos", limit=5000)["items"]}
    now = datetime.now(timezone.utc).isoformat()
    removals, updates = [], []
    with _conn() as c:
        c.executescript(SCHEMA)
        sent = [_row(r) for r in c.execute("SELECT * FROM push_queue WHERE op='add' AND status='enviado'")]
        for i in sent:
            st = states.get(i["observable_id"])
            expired = (not st) or st["status"] != "ativo" or (st.get("valid_until") and st["valid_until"] < now)
            pending = c.execute("SELECT 1 FROM push_queue WHERE parent_id=? AND status IN ('proposto','aprovado')", (i["id"],)).fetchone()
            if pending:
                continue
            if expired:
                cur = c.execute("INSERT INTO push_queue(target,op,observable_id,ioc_type,ioc_kind,value,action,severity,expiration,score,status,reason,"
                                "proposed_by,proposed_at,remote_id,parent_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                (i["target"], "remove", i["observable_id"], i["ioc_type"], i["ioc_kind"], i["value"], i["action"], i["severity"],
                                 i["expiration"], st["current_score"] if st else 0, "proposto",
                                 "IOC vencido pelo decaimento — remoção PROPOSTA (requer aprovação)", actor, utcnow(), i["remote_id"], i["id"]))
                removals.append(cur.lastrowid)
            elif i["target"] == "falcon" and st and st.get("valid_until") and i.get("expiration") and st["valid_until"][:10] > str(i["expiration"])[:10]:
                cur = c.execute("INSERT INTO push_queue(target,op,observable_id,ioc_type,ioc_kind,value,action,severity,expiration,score,status,reason,"
                                "proposed_by,proposed_at,remote_id,parent_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                (i["target"], "update", i["observable_id"], i["ioc_type"], i["ioc_kind"], i["value"], i["action"],
                                 falcon.severity(st["current_score"]), st["valid_until"], st["current_score"], "proposto",
                                 "IOC revalorizado — nova validade sincronizada com o decaimento (requer aprovação)", actor, utcnow(), i["remote_id"], i["id"]))
                updates.append(cur.lastrowid)
    return {"removals_proposed": removals, "updates_proposed": updates, "checked": len(sent)}
