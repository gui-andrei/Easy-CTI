"""Configuração e estado das integrações da etapa 3 (Falcon, Wazuh) — sempre no SQLite local (nunca segredos)."""
from __future__ import annotations

import json
from typing import Any

from .db import connection, utcnow

SCHEMA = "CREATE TABLE IF NOT EXISTS integration_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);"


def get(prefix: str, defaults: dict[str, Any] | None = None) -> dict[str, Any]:
    out = dict(defaults or {})
    with connection() as c:
        c.executescript(SCHEMA)
        for k, v in c.execute("SELECT key, value FROM integration_settings WHERE key LIKE ?", (prefix + ".%",)):
            out[k[len(prefix) + 1:]] = json.loads(v)
    return out


def put(prefix: str, values: dict[str, Any]) -> None:
    with connection() as c:
        c.executescript(SCHEMA)
        for k, v in values.items():
            c.execute("INSERT OR REPLACE INTO integration_settings(key,value,updated_at) VALUES (?,?,?)",
                      (f"{prefix}.{k}", json.dumps(v, ensure_ascii=False), utcnow()))


def mark(prefix: str, what: str, ok: bool, detail: Any = None, error: str | None = None) -> None:
    """Registra a última execução (teste, importação de alertas, envio) e o último erro, para os cards de Integrações."""
    vals: dict[str, Any] = {f"last_{what}": {"at": utcnow(), "ok": ok, "detail": detail, "error": error}}
    if error:
        vals["last_error"] = {"at": utcnow(), "what": what, "error": error}
    put(prefix, vals)
