"""Migração do histórico existente para a base de conhecimento (v2.3.0).

* Lê a tabela ``investigations`` (somente leitura: nada é alterado ou apagado nela).
* Para cada investigação cria o observável, o relatório "Investigação #N" e as relações explícitas
  das evidências salvas — a mesma rotina usada nas investigações novas.
* Idempotente: ids determinísticos + marca d'água ``migration.last_investigation_id`` em ``kb_meta``.
  Reexecutar não duplica nada; ``full=True`` reprocessa tudo (também sem duplicar).
"""
from __future__ import annotations

import json
from typing import Any

from ..db import connection
from . import stix
from .populate import from_investigation
from .store import kb


def migrate(full: bool = False, batch: int = 500, path=None) -> dict[str, Any]:
    with kb(path) as store:
        state = store.meta("migration") or {}
        start = 0 if full else int(state.get("last_investigation_id") or 0)
    processed, skipped, errors, last = 0, 0, [], start
    while True:
        with connection(path) as conn:
            rows = [dict(r) for r in conn.execute(
                "SELECT id, created_at, indicator, indicator_type, score, verdict, evidence_json FROM investigations "
                "WHERE id > ? ORDER BY id LIMIT ?", (last, batch))]
        if not rows:
            break
        with kb(path) as store:
            for r in rows:
                last = r["id"]
                try:
                    evidence = json.loads(r["evidence_json"] or "{}")
                    if r["indicator_type"] not in stix.IOC_TO_SCO and r["indicator_type"] != "cve":
                        skipped += 1
                        continue
                    from_investigation(store, r["id"], r["created_at"], r["indicator_type"], r["indicator"],
                                       evidence if isinstance(evidence, dict) else {}, r["verdict"], r["score"])
                    processed += 1
                except (ValueError, TypeError, KeyError) as exc:
                    errors.append({"investigation_id": r["id"], "error": f"{type(exc).__name__}: {str(exc)[:160]}"})
            new_state = {"last_investigation_id": last, "at": stix.now(),
                         "processed_total": int(state.get("processed_total") or 0) + processed}
            store.set_meta("migration", new_state)
    with connection(path) as conn:
        total = conn.execute("SELECT COUNT(*) FROM investigations").fetchone()[0]
    return {"processed": processed, "skipped": skipped, "errors": errors[:50], "last_investigation_id": last,
            "investigations_total": total, "full": full}
