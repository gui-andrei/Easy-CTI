"""Backend Elasticsearch 8.x (padrão quando ativado) / OpenSearch 2.x (alternativa) do CTI — v2.4.0.

Arquitetura (detalhes em docs/ELASTICSEARCH.md):

* **SQLite local** continua guardando usuários, sessões, cofre, configurações e auditoria (consistência imediata e
  transações curtas) e serve de **diário transacional** das escritas de inteligência.
* **Outbox transacional:** gatilhos SQLite nas tabelas de inteligência registram cada inclusão/alteração/exclusão em
  ``storage_outbox`` *na mesma transação* da escrita. Depois do ``commit``, o CTI envia as mudanças pela API ``_bulk``
  com ``refresh=wait_for`` (a tela que grava já lê o dado no Elasticsearch). Se o cluster estiver fora do ar ou o
  cofre bloqueado, as mudanças ficam na fila — nada se perde — e seguem na próxima escrita ou em "Sincronizar agora".
* **Versionamento externo:** cada documento leva ``version`` = sequência do outbox + 1 (``version_type=external_gte``);
  a migração usa a versão 1. Assim uma migração antiga nunca sobrescreve uma alteração mais nova.
* ``_id`` determinístico (id STIX / chave primária / SHA-256 da chave composta): reimportar nunca duplica.
* Busca global, KPIs (agregações) e a busca do grafo leem do Elasticsearch; as telas que ainda leem a cópia
  operacional em SQLite continuam idênticas.
"""
from __future__ import annotations

import logging
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from . import es_client as esc
from . import es_indices as ix
from .es_client import EsClient, StorageError, StorageClusterRed

log = logging.getLogger("cti.storage")
SCHEMA_VERSION = 1
MIGRATION_VERSION = 1  # versão externa usada pela migração; o outbox usa seq+1 (sempre ≥ 2)
SUPPORTED_MAJOR = {"elasticsearch": 8, "opensearch": 2}

STORAGE_SCHEMA = """
CREATE TABLE IF NOT EXISTS storage_outbox (seq INTEGER PRIMARY KEY AUTOINCREMENT, tbl TEXT NOT NULL, key TEXT NOT NULL,
 op TEXT NOT NULL, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS storage_deadletter (seq INTEGER PRIMARY KEY, tbl TEXT NOT NULL, key TEXT NOT NULL, op TEXT NOT NULL,
 error TEXT NOT NULL, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS storage_state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS storage_migration (tbl TEXT PRIMARY KEY, last_rowid INTEGER NOT NULL DEFAULT 0, rows_total INTEGER NOT NULL DEFAULT 0,
 indexed INTEGER NOT NULL DEFAULT 0, skipped INTEGER NOT NULL DEFAULT 0, newer INTEGER NOT NULL DEFAULT 0, errors INTEGER NOT NULL DEFAULT 0,
 status TEXT NOT NULL DEFAULT 'pendente', started_at TEXT, finished_at TEXT);
"""

_FLUSH_LOCK = threading.Lock()
_MIGRATE_LOCK = threading.Lock()
_state: dict[str, Any] = {"last_flush": None, "last_error": None, "backoff_until": 0.0, "backoff": 0.0, "flushed": 0}
_progress: dict[str, Any] = {"running": False}
_INIT_OK: set[str] = set()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def flavor_of(name: str | None = None) -> str:
    import os
    n = (name or os.getenv("CTI_STORAGE_BACKEND", "sqlite")).strip().lower()
    if n in ("elasticsearch", "opensearch"):
        return n
    f = os.getenv("CTI_ES_FLAVOR", "elasticsearch").strip().lower()
    return f if f in ("elasticsearch", "opensearch") else "elasticsearch"


def client(flavor: str | None = None) -> EsClient:
    return EsClient(esc.config(), flavor_of(flavor))


# ----------------------------------------------------------------------------- nomes
def names(cfg: dict[str, Any], type_name: str, lifecycle: str | None) -> dict[str, str]:
    p = cfg["prefix"] + type_name
    return {"read": p, "write": p + "-write", "template": p + "-template",
            "pattern": p + ("-0*" if lifecycle else "-v*"), "first": p + ("-000001" if lifecycle else f"-v{SCHEMA_VERSION}")}


def policy_name(cfg: dict[str, Any], lifecycle: str) -> str:
    return f"{cfg['prefix']}{lifecycle}-policy"


def lifecycle_days(cfg: dict[str, Any], lifecycle: str) -> int:
    return cfg["raw_retention_days"] if lifecycle == "raw" else cfg["news_retention_days"]


def types_enabled(cfg: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {t: d for t, d in ix.all_types().items() if not d["audit"] or cfg["audit_mirror"]}


def ilm_policy(cfg: dict[str, Any], lifecycle: str) -> dict[str, Any]:
    days = lifecycle_days(cfg, lifecycle)
    return {"policy": {"_meta": {"managed_by": "cti", "description": f"CTI: retenção de {days} dias ({lifecycle})"},
                       "phases": {"hot": {"actions": {"rollover": {"max_age": cfg["rollover_max_age"], "max_primary_shard_size": "10gb"}}},
                                  "delete": {"min_age": f"{days}d", "actions": {"delete": {}}}}}}


def ism_policy(cfg: dict[str, Any], lifecycle: str, patterns: list[str]) -> dict[str, Any]:
    days = lifecycle_days(cfg, lifecycle)
    return {"policy": {"description": f"CTI: retenção de {days} dias ({lifecycle})", "default_state": "hot",
                       "states": [{"name": "hot", "actions": [{"rollover": {"min_index_age": cfg["rollover_max_age"],
                                                                            "min_primary_shard_size": "10gb"}}],
                                   "transitions": [{"state_name": "delete", "conditions": {"min_index_age": f"{days}d"}}]},
                                  {"name": "delete", "actions": [{"delete": {}}], "transitions": []}],
                       "ism_template": [{"index_patterns": patterns, "priority": 100}]}}


def index_template(cfg: dict[str, Any], flavor: str, type_name: str, d: dict[str, Any]) -> dict[str, Any]:
    n = names(cfg, type_name, d["lifecycle"])
    settings = {"number_of_shards": cfg["shards"], "number_of_replicas": cfg["replicas"], "analysis": ix.ANALYSIS,
                "refresh_interval": "1s"}
    if d["lifecycle"]:
        if flavor == "opensearch":
            settings["plugins.index_state_management.rollover_alias"] = n["write"]
        else:
            settings["index.lifecycle.name"] = policy_name(cfg, d["lifecycle"])
            settings["index.lifecycle.rollover_alias"] = n["write"]
    return {"index_patterns": [n["pattern"]], "priority": 200,
            "template": {"settings": settings, "mappings": ix.mapping(type_name), "aliases": {n["read"]: {}}},
            "_meta": {"managed_by": "cti", "schema_version": SCHEMA_VERSION, "label": d["label"]}}


# ----------------------------------------------------------------------------- inicialização (modelos, ILM/ISM, aliases)
def cluster_info(c: EsClient) -> dict[str, Any]:
    root = c.get("/")
    ver = (root.get("version") or {}) if isinstance(root, dict) else {}
    number = str(ver.get("number") or "?")
    dist = str(ver.get("distribution") or ("opensearch" if c.flavor == "opensearch" else "elasticsearch"))
    health = c.get("/_cluster/health")
    major = int(number.split(".")[0]) if number[:1].isdigit() else 0
    warn = None
    if major and major != SUPPORTED_MAJOR[c.flavor]:
        warn = f"Versão {number} fora da faixa testada ({c.product} {SUPPORTED_MAJOR[c.flavor]}.x)."
    if (dist == "opensearch") != (c.flavor == "opensearch"):
        warn = (f"O cluster responde como {dist}, mas o CTI está configurado para {c.flavor}. Ajuste CTI_STORAGE_BACKEND "
                "(elasticsearch|opensearch).")
    return {"name": root.get("cluster_name") if isinstance(root, dict) else None, "version": number, "distribution": dist,
            "health": health.get("status"), "nodes": health.get("number_of_nodes"), "active_shards": health.get("active_shards"),
            "unassigned_shards": health.get("unassigned_shards"), "warning": warn}


def init(flavor: str | None = None, c: EsClient | None = None) -> dict[str, Any]:
    """Cria/atualiza políticas de ciclo de vida, modelos de índice, índices iniciais e aliases (idempotente)."""
    c = c or client(flavor)
    cfg = c.cfg
    info = cluster_info(c)
    if info["health"] == "red":
        raise StorageClusterRed(f"Cluster {c.product} em estado VERMELHO: há shards primários indisponíveis. Corrija o cluster "
                                "antes de inicializar os índices (GET /_cluster/allocation/explain).")
    report: dict[str, Any] = {"cluster": info, "policies": [], "templates": [], "created": [], "existing": [], "warnings": []}
    types = types_enabled(cfg)
    for lc in ("raw", "news"):
        pname = policy_name(cfg, lc)
        if c.flavor == "opensearch":
            patterns = [names(cfg, t, d["lifecycle"])["pattern"] for t, d in types.items() if d["lifecycle"] == lc]
            cur = c.get(f"/_plugins/_ism/policies/{pname}", ok=(404,))
            params = None
            if isinstance(cur, dict) and cur.get("_seq_no") is not None:
                params = {"if_seq_no": cur["_seq_no"], "if_primary_term": cur["_primary_term"]}
            c.put(f"/_plugins/_ism/policies/{pname}", ism_policy(cfg, lc, patterns), params=params)
        else:
            c.put(f"/_ilm/policy/{pname}", ilm_policy(cfg, lc))
        report["policies"].append({"name": pname, "retention_days": lifecycle_days(cfg, lc)})
    for t, d in types.items():
        n = names(cfg, t, d["lifecycle"])
        c.put(f"/_index_template/{n['template']}", index_template(cfg, c.flavor, t, d))
        report["templates"].append(n["template"])
        cur = c.get(f"/_alias/{n['write']}", ok=(404,))
        if isinstance(cur, dict) and cur and not cur.get("error") and cur.get("status") != 404:
            report["existing"].append(n["read"])
            try:
                c.put(f"/{n['write']}/_mapping", {"properties": {**ix.COMMON, **d["fields"]}})
            except esc.StorageRequestError as exc:
                report["warnings"].append(f"{n['read']}: mapeamento não pôde ser atualizado sem reindexação ({exc}).")
            continue
        body = {"aliases": {n["write"]: {"is_write_index": True}, n["read"]: {}}}
        try:
            c.put(f"/{n['first']}", body)
            report["created"].append(n["first"])
        except esc.StorageRequestError as exc:
            if "resource_already_exists" in str(exc):
                c.post("/_aliases", {"actions": [{"add": {"index": n["first"], "alias": n["write"], "is_write_index": True}},
                                                 {"add": {"index": n["first"], "alias": n["read"]}}]})
                report["existing"].append(n["read"])
            else:
                raise
    if not types_enabled(cfg).get("audit"):
        report["warnings"].append("Espelho da auditoria desligado (CTI_ES_AUDIT_MIRROR=false): a auditoria fica só no SQLite local.")
    _set_state("initialized_at", _now())
    _INIT_OK.add(c.base + cfg["prefix"])
    return report


def _ensure_initialized(c: EsClient) -> None:
    """Nunca deixa o cluster criar índices automaticamente com mapeamento dinâmico: exige o storage-init antes."""
    k = c.base + c.cfg["prefix"]
    if k in _INIT_OK:
        return
    r = c.get(f"/_alias/{names(c.cfg, 'kb-objects', None)['write']}", ok=(404,))
    if not isinstance(r, dict) or not r or r.get("status") == 404 or r.get("error"):
        raise esc.StorageConfigError("Índices do CTI ainda não inicializados no cluster: rode `python -m cti storage-init` ou o botão "
                                     "“Inicializar índices” em Configurações › Banco de dados. As alterações ficam na fila até lá.")
    _INIT_OK.add(k)


# ----------------------------------------------------------------------------- estado local (SQLite)
def _local(fn):
    from ..db import connection
    with connection() as conn:
        conn.executescript(STORAGE_SCHEMA)
        return fn(conn)


def _set_state(key: str, value: str) -> None:
    _local(lambda c: c.execute("INSERT INTO storage_state(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                               (key, value)))


def _get_state(conn) -> dict[str, str]:
    return {r[0]: r[1] for r in conn.execute("SELECT key, value FROM storage_state")}


# ----------------------------------------------------------------------------- outbox: gatilhos
def _key_expr(alias: str, cols: tuple[str, ...]) -> str:
    return " || char(31) || ".join(f"ifnull(CAST({alias}.{c} AS TEXT),'')" for c in cols)


def trigger_sql(spec: ix.Spec) -> str:
    t, new, old = spec.table, _key_expr("NEW", spec.key), _key_expr("OLD", spec.key)
    ins = "INSERT INTO storage_outbox(tbl,key,op,at) VALUES ('{t}', {k}, '{op}', strftime('%Y-%m-%dT%H:%M:%fZ','now'))"
    return (f"CREATE TRIGGER IF NOT EXISTS cti_sync_{t}_i AFTER INSERT ON {t} BEGIN {ins.format(t=t, k=new, op='U')}; END;\n"
            f"CREATE TRIGGER IF NOT EXISTS cti_sync_{t}_u AFTER UPDATE ON {t} BEGIN {ins.format(t=t, k=new, op='U')}; "
            f"INSERT INTO storage_outbox(tbl,key,op,at) SELECT '{t}', {old}, 'D', strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE ({old}) <> ({new}); END;\n"
            f"CREATE TRIGGER IF NOT EXISTS cti_sync_{t}_d AFTER DELETE ON {t} BEGIN {ins.format(t=t, k=old, op='D')}; END;\n")


def _master(conn) -> tuple[set[str], set[str]]:
    tables, triggers = set(), set()
    for typ, name in conn.execute("SELECT type, name FROM sqlite_master WHERE type IN ('table','trigger')"):
        (tables if typ == "table" else triggers).add(name)
    return tables, triggers


def wire(conn, audit_mirror: bool | None = None) -> list[str]:
    """Instala os gatilhos do outbox nas tabelas de inteligência existentes. Retorna as tabelas ligadas agora."""
    audit_mirror = esc.config()["audit_mirror"] if audit_mirror is None else audit_mirror
    tables, triggers = _master(conn)
    if "storage_outbox" not in tables:
        conn.executescript(STORAGE_SCHEMA)
    wired = []
    for t, spec in ix.SPECS.items():
        if t not in tables:
            continue
        has = f"cti_sync_{t}_i" in triggers
        if spec.audit and not audit_mirror:
            if has:
                for s in "iud":
                    conn.execute(f"DROP TRIGGER IF EXISTS cti_sync_{t}_{s}")
            continue
        if not has:
            n = int(conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0])
            conn.executescript(trigger_sql(spec))
            wired.append(t)
            if n:  # linhas anteriores ao outbox: só a migração (storage-migrate) as leva ao cluster
                conn.execute("INSERT INTO storage_state(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                             (f"legacy:{t}", str(n)))
    if wired:
        conn.execute("INSERT INTO storage_state(key,value) VALUES ('wired_at',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                     (_now(),))
    return wired


def unwire(conn) -> int:
    _, triggers = _master(conn)
    n = 0
    for name in triggers:
        if name.startswith("cti_sync_"):
            conn.execute(f"DROP TRIGGER IF EXISTS {name}")
            n += 1
    if n:
        try:
            conn.execute("INSERT INTO storage_state(key,value) VALUES ('unwired_at',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                         (_now(),))
        except sqlite3.OperationalError:
            pass
    return n


class SyncHook:
    """Ligado em ``cti.db.connection()`` quando o backend é elasticsearch/opensearch."""

    def __init__(self, flavor: str):
        self.flavor = flavor

    def before(self, conn) -> set[str]:
        wire(conn)
        conn.commit()
        return _master(conn)[0]

    def after(self, conn, tables_before: set[str]) -> None:
        tables_now = _master(conn)[0]
        new = [t for t in tables_now - tables_before if t in ix.SPECS]
        if new:
            wired = wire(conn)
            for t in wired:  # tabela criada nesta conexão: todas as linhas são novas (nada de legado a migrar)
                spec = ix.SPECS[t]
                conn.execute(f"INSERT INTO storage_outbox(tbl,key,op,at) SELECT '{t}', {_key_expr(t, spec.key)}, 'U', ? FROM {t}", (_now(),))
                conn.execute("DELETE FROM storage_state WHERE key=?", (f"legacy:{t}",))
            conn.commit()
        if conn.execute("SELECT 1 FROM storage_outbox LIMIT 1").fetchone():
            if time.time() < _state["backoff_until"]:
                return
            try:
                flush(conn, flavor=self.flavor)
            except Exception as exc:  # noqa: BLE001 - a escrita local já foi confirmada; a fila segue para a próxima tentativa
                log.warning("Sincronização com o %s adiada: %s", self.flavor, esc.redact(exc))


# ----------------------------------------------------------------------------- outbox: envio
def _fetch(conn, spec: ix.Spec, kv: list[str]) -> dict[str, Any] | None:
    where = " AND ".join(f"{c}=?" for c in spec.key)
    row = conn.execute(f"SELECT * FROM {spec.table} WHERE {where}", kv).fetchone()
    if row is None:
        return None
    return dict(row) if isinstance(row, sqlite3.Row) else dict(zip([d[0] for d in conn.execute(f"SELECT * FROM {spec.table} LIMIT 0").description], row))


def _locate(c: EsClient, cfg, by_type: dict[str, list[str]]) -> dict[tuple[str, str], str]:
    """Índice concreto de documentos já existentes em tipos com rollover (atualizar onde estão, sem duplicar entre gerações)."""
    found: dict[tuple[str, str], str] = {}
    types = ix.all_types()
    for t, ids in by_type.items():
        if not types.get(t, {}).get("lifecycle") or not ids:
            continue
        alias = names(cfg, t, "x")["read"]
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            r = c.post(f"/{alias}/_search", {"size": len(chunk), "_source": False, "query": {"ids": {"values": chunk}}},
                       params={"ignore_unavailable": "true", "allow_no_indices": "true"})
            for h in (r.get("hits") or {}).get("hits") or []:
                found[(t, h["_id"])] = h["_index"]
    return found


def _actions_for(spec: ix.Spec, row: dict[str, Any] | None, kv: list[str], version: int, cfg, located, now: str) -> list[tuple[dict, dict | None]]:
    types = ix.all_types()
    out: list[tuple[dict, dict | None]] = []

    def target(t: str, did: str) -> str:
        return located.get((t, did)) or names(cfg, t, types[t]["lifecycle"])["write"]

    if row is None:
        did = ix.doc_id(spec, kv)
        if spec.audit:
            return []  # auditoria espelhada é somente-inclusão
        out.append(({"delete": {"_index": target(spec.type, did), "_id": did, "version": version, "version_type": "external_gte"}}, None))
        for t, d_id in ix.derived_ids(spec, kv):
            out.append(({"delete": {"_index": target(t, d_id), "_id": d_id, "version": version, "version_type": "external_gte"}}, None))
        return out
    docs = ix.build_docs(spec, row, kv, now, cfg["evidence_max_chars"])
    produced = set()
    for t, did, doc in docs:
        produced.add((t, did))
        if spec.audit:
            out.append(({"create": {"_index": names(cfg, t, None)["write"], "_id": did}}, doc))
        else:
            out.append(({"index": {"_index": target(t, did), "_id": did, "version": version, "version_type": "external_gte"}}, doc))
    for t, d_id in ix.derived_ids(spec, kv):
        if (t, d_id) not in produced:
            out.append(({"delete": {"_index": target(t, d_id), "_id": d_id, "version": version, "version_type": "external_gte"}}, None))
    return out


def _ok(op: str, status: int, item: dict) -> str:
    """ok | newer | retry | dead"""
    if 200 <= status < 300:
        return "ok"
    if status == 404 and op == "delete":
        return "ok"
    if status == 409:  # versão mais nova já indexada (ou auditoria já espelhada)
        return "newer"
    if status in (429, 500, 502, 503, 504):
        return "retry"
    return "dead"


def send(c: EsClient, actions: list[tuple[dict, dict | None]], refresh: str | None) -> list[tuple[str, str]]:
    """Envia em lotes; retorna (resultado, erro) por ação, na mesma ordem."""
    results: list[tuple[str, str]] = []
    size = c.cfg["bulk_size"]
    for i in range(0, len(actions), size):
        chunk = actions[i:i + size]
        lines: list[Any] = []
        for meta, doc in chunk:
            lines.append(meta)
            if doc is not None:
                lines.append(doc)
        r = c.bulk(lines, refresh=refresh)
        items = r.get("items") or []
        if len(items) != len(chunk):
            raise esc.StorageServerError("Resposta do _bulk incompleta (itens divergentes).")
        for it in items:
            op, body = next(iter(it.items()))
            status = int(body.get("status") or 0)
            err = body.get("error")
            msg = ""
            if err:
                msg = esc.redact(f"{err.get('type')}: {err.get('reason')}" if isinstance(err, dict) else err)[:300]
            results.append((_ok(op, status, body), msg))
    return results


def pending(conn) -> int:
    try:
        return int(conn.execute("SELECT COUNT(*) FROM storage_outbox").fetchone()[0])
    except sqlite3.OperationalError:
        return 0


def flush(conn=None, flavor: str | None = None, limit: int = 20000, c: EsClient | None = None) -> dict[str, Any]:
    """Envia a fila do outbox. Seguro para chamar várias vezes (idempotente)."""
    if conn is None:
        return _local(lambda cn: flush(cn, flavor=flavor, limit=limit, c=c))
    if not _FLUSH_LOCK.acquire(timeout=15):
        return {"sent": 0, "pending": pending(conn), "skipped": "outra sincronização em andamento"}
    try:
        rows = conn.execute("SELECT seq, tbl, key, op FROM storage_outbox ORDER BY seq LIMIT ?", (limit,)).fetchall()
        if not rows:
            return {"sent": 0, "pending": 0}
        latest: dict[tuple[str, str], tuple[int, str]] = {}
        seqs: dict[tuple[str, str], list[int]] = {}
        for seq, tbl, key, op in rows:
            latest[(tbl, key)] = (seq, op)
            seqs.setdefault((tbl, key), []).append(seq)
        c = c or client(flavor)
        _ensure_initialized(c)
        cfg = c.cfg
        now = _now()
        plan: list[tuple[tuple[str, str], list[tuple[dict, dict | None]]]] = []
        lookups: dict[str, list[str]] = {}
        fetched: dict[tuple[str, str], dict | None] = {}
        for (tbl, key), (seq, op) in latest.items():
            spec = ix.SPECS.get(tbl)
            if not spec:
                continue
            kv = key.split("\x1f")
            fetched[(tbl, key)] = None if op == "D" else _fetch(conn, spec, kv)
            did = ix.doc_id(spec, kv)
            lookups.setdefault(spec.type, []).append(did)
            for t, d_id in ix.derived_ids(spec, kv):
                lookups.setdefault(t, []).append(d_id)
        located = _locate(c, cfg, lookups)
        for (tbl, key), (seq, op) in latest.items():
            spec = ix.SPECS.get(tbl)
            if not spec:
                plan.append(((tbl, key), []))
                continue
            plan.append(((tbl, key), _actions_for(spec, fetched[(tbl, key)], key.split("\x1f"), seq + 1, cfg, located, now)))
        flat = [a for _, acts in plan for a in acts]
        results = send(c, flat, refresh="wait_for") if flat else []
        pos, done, dead, retry = 0, [], [], 0
        for k, acts in plan:
            res = results[pos:pos + len(acts)]
            pos += len(acts)
            if any(r == "retry" for r, _ in res):
                retry += 1
                continue
            errs = [m for r, m in res if r == "dead"]
            if errs:
                dead.append((k, errs[0]))
            done.append(k)
        for k in done:
            conn.executemany("DELETE FROM storage_outbox WHERE seq=?", [(s,) for s in seqs[k]])
        for (tbl, key), err in dead:
            seq, op = latest[(tbl, key)]
            conn.execute("INSERT OR REPLACE INTO storage_deadletter(seq,tbl,key,op,error,at) VALUES (?,?,?,?,?,?)",
                         (seq, tbl, key, op, err, now))
        conn.commit()
        _state.update(last_flush=now, backoff=0.0, backoff_until=0.0, flushed=_state["flushed"] + len(done))
        if retry:
            _state["last_error"] = {"at": now, "message": f"{retry} item(ns) recusado(s) temporariamente (429/5xx); nova tentativa na próxima escrita."}
        return {"sent": len(done), "dead": len(dead), "retry": retry, "pending": pending(conn)}
    except StorageError as exc:
        b = min(60.0, max(5.0, _state["backoff"] * 2 or 5.0))
        _state.update(last_error={"at": _now(), "message": esc.redact(exc), "code": exc.code}, backoff=b, backoff_until=time.time() + b)
        raise
    finally:
        _FLUSH_LOCK.release()


def reset_runtime_backoff() -> None:
    _state.update(backoff=0.0, backoff_until=0.0)


def reset_runtime() -> None:
    _INIT_OK.clear()
    _state.update(last_flush=None, last_error=None, backoff_until=0.0, backoff=0.0, flushed=0)
    _progress.clear()
    _progress["running"] = False


# ----------------------------------------------------------------------------- status
def local_counts(conn) -> dict[str, int]:
    tables, _ = _master(conn)
    return {t: int(conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]) for t in ix.SPECS if t in tables}


def status(probe: bool = True) -> dict[str, Any]:
    import os
    from . import base
    backend_name = os.getenv("CTI_STORAGE_BACKEND", "sqlite").strip().lower() or "sqlite"
    cfg = esc.config()
    flavor = flavor_of()
    product = "OpenSearch" if flavor == "opensearch" else "Elasticsearch"
    out: dict[str, Any] = {
        "backend": backend_name, "backend_label": base.LABELS.get(backend_name, backend_name), "target": flavor, "target_label": product,
        "search_enabled": backend_name in ("elasticsearch", "opensearch"),
        "config": {"url": cfg["url"], "prefix": cfg["prefix"], "verify_tls": cfg["verify_tls"], "ca_cert": bool(cfg["ca_cert"]),
                   "audit_mirror": cfg["audit_mirror"], "bulk_size": cfg["bulk_size"], "timeout": cfg["timeout"],
                   "raw_retention_days": cfg["raw_retention_days"], "news_retention_days": cfg["news_retention_days"]},
        "tls_warning": esc.tls_warning(cfg), "credentials": esc.credentials_state(),
        "local_only": list(ix.LOCAL_ONLY), "sync": {**{k: v for k, v in _state.items() if k != "backoff_until"},
                                                    "retry_in_s": max(0, round(_state["backoff_until"] - time.time()))},
        "migration_progress": dict(_progress)}
    try:
        esc.validate_url(cfg["url"], cfg)
        out["url_error"] = None
    except StorageError as exc:
        out["url_error"] = str(exc)

    def loc(conn):
        conn.executescript(STORAGE_SCHEMA)
        st = _get_state(conn)
        mig = {r["tbl"]: dict(r) for r in conn.execute("SELECT * FROM storage_migration")}
        dl = [dict(r) for r in conn.execute("SELECT seq, tbl, key, op, error, at FROM storage_deadletter ORDER BY seq DESC LIMIT 20")]
        return {"pending": pending(conn), "deadletter": int(conn.execute("SELECT COUNT(*) FROM storage_deadletter").fetchone()[0]),
                "deadletter_recent": dl, "state": st, "migration": mig, "rows": local_counts(conn)}
    out["local"] = _local(loc)
    st = out["local"]["state"]
    legacy = {k[7:]: int(v) for k, v in st.items() if k.startswith("legacy:")}
    out["legacy_tables"] = legacy
    out["migration_recommended"] = bool(out["search_enabled"] and (
        (legacy and (not st.get("migrated_at") or st.get("wired_at", "") > st.get("migrated_at", ""))) or
        (st.get("unwired_at") and st.get("unwired_at") > st.get("migrated_at", ""))))
    if probe and not out["url_error"]:
        try:
            c = client(flavor)
            out["cluster"] = cluster_info(c)
            out["indices"] = indices(c)
            out["documents"] = sum(i.get("docs", 0) for i in out["indices"])
            out["reachable"] = True
        except StorageError as exc:
            out["reachable"] = False
            out["error"] = {"message": esc.redact(exc), "code": exc.code}
    return out


def indices(c: EsClient) -> list[dict[str, Any]]:
    cfg = c.cfg
    rows = c.get(f"/_cat/indices/{cfg['prefix']}*", params={"format": "json", "h": "index,health,status,docs.count,store.size"},
                 ok=(404,))
    if not isinstance(rows, list):
        rows = []
    al = c.get(f"/_alias/{cfg['prefix']}*", ok=(404,))
    aliases = {}
    if isinstance(al, dict):
        for idx, v in al.items():
            if isinstance(v, dict):
                aliases[idx] = sorted((v.get("aliases") or {}).keys())
    out = []
    for r in rows:
        name = r.get("index")
        try:
            docs = int(r.get("docs.count") or 0)
        except ValueError:
            docs = 0
        out.append({"index": name, "health": r.get("health"), "status": r.get("status"), "docs": docs, "size": r.get("store.size"),
                    "aliases": aliases.get(name, [])})
    return sorted(out, key=lambda x: x["index"] or "")


def test_connection(flavor: str | None = None) -> dict[str, Any]:
    c = client(flavor)
    info = cluster_info(c)
    res = {"ok": info["health"] in ("green", "yellow"), "cluster": info, "url": c.base, "credentials": esc.credentials_state(),
           "tls_warning": esc.tls_warning(c.cfg)}
    if info["health"] == "red":
        res["message"] = (f"Conectado, mas o cluster está VERMELHO (shards primários indisponíveis). Escritas e buscas podem falhar.")
    elif info["health"] == "yellow":
        res["message"] = ("Conectado. Cluster AMARELO — normal em nó único (réplicas não alocadas; use CTI_ES_REPLICAS=0).")
    else:
        res["message"] = f"Conectado ao {c.product} {info['version']} — cluster VERDE."
    return res


# ----------------------------------------------------------------------------- busca global, busca do grafo e KPIs
def _read_aliases(cfg, types: list[str]) -> str:
    all_t = ix.all_types()
    return ",".join(names(cfg, t, all_t[t]["lifecycle"])["read"] for t in types if t in all_t)


def global_search(q: str, types: list[str] | None = None, size: int = 20, after: list | None = None,
                  c: EsClient | None = None) -> dict[str, Any]:
    q = (q or "").strip()[:200]
    if len(q) < 2:
        raise ValueError("Digite pelo menos 2 caracteres para buscar.")
    size = max(1, min(100, int(size)))
    c = c or client()
    cfg = c.cfg
    sel = [t for t in (types or ix.SEARCHABLE) if t in ix.SEARCHABLE] or list(ix.SEARCHABLE)
    body: dict[str, Any] = {
        "size": size, "track_total_hits": True,
        "query": {"bool": {"should": [{"multi_match": {"query": q, "fields": ["title^3", "search_text", "keywords^5"],
                                                       "type": "best_fields", "operator": "and"}},
                                      {"term": {"keywords": q}}, {"term": {"keywords": q.lower()}}],
                           "minimum_should_match": 1}},
        "sort": [{"_score": "desc"}, {"synced_at": {"order": "desc", "unmapped_type": "date"}}, {"doc_id": "asc"}],
        "highlight": {"pre_tags": ["\u00ab"], "post_tags": ["\u00bb"],
                      "fields": {"search_text": {"fragment_size": 160, "number_of_fragments": 1}, "title": {"number_of_fragments": 0}}},
        "aggs": {"by_table": {"terms": {"field": "table", "size": 40}}},
        "_source": ["doc_id", "table", "title", "synced_at", "severity", "type", "url", "ref_id", "id", "indicator", "asset", "term",
                    "tlp", "cve", "status", "kind", "first_seen", "created_at"]}
    if after:
        body["search_after"] = after
    r = c.post(f"/{_read_aliases(cfg, sel)}/_search", body, params={"ignore_unavailable": "true", "allow_no_indices": "true"})
    hits = (r.get("hits") or {})
    total = hits.get("total")
    total = total.get("value") if isinstance(total, dict) else total
    items = []
    for h in hits.get("hits") or []:
        src = h.get("_source") or {}
        table = src.get("table") or ""
        spec = ix.SPECS.get(table)
        meta = ix.DERIVED_TYPES.get(table) or {}
        hl = h.get("highlight") or {}
        items.append({"id": h.get("_id"), "table": table, "label": spec.label if spec else meta.get("label", table),
                      "area": spec.area if spec else meta.get("area", ""), "title": src.get("title") or h.get("_id"),
                      "snippet": (hl.get("search_text") or hl.get("title") or [""])[0][:400], "score": h.get("_score"),
                      "at": src.get("synced_at"), "severity": src.get("severity"), "type": src.get("type") or src.get("kind"),
                      "url": src.get("url"), "ref": src.get("id") or src.get("ref_id") or src.get("indicator") or src.get("asset"),
                      "tlp": src.get("tlp")})
    last = (hits.get("hits") or [])[-1:] if hits.get("hits") else []
    facets = {b["key"]: b["doc_count"] for b in ((r.get("aggregations") or {}).get("by_table") or {}).get("buckets") or []}
    return {"query": q, "total": total, "items": items, "facets": facets,
            "next_after": last[0].get("sort") if last and len(items) == size else None}


def graph_search_ids(q: str, types: list[str], exclude: list[str], limit: int, c: EsClient | None = None) -> list[str]:
    """Substitui o LIKE '%termo%' do SQLite por consulta em campos analisados/keyword no índice de objetos STIX."""
    c = c or client()
    filt: list[dict] = []
    if types:
        filt.append({"terms": {"type": types}})
    query: dict[str, Any] = {"bool": {"filter": filt, "must_not": [{"terms": {"type": exclude}}] if not types and exclude else []}}
    if q:
        query["bool"]["should"] = [{"multi_match": {"query": q, "fields": ["name^3", "search_text", "aliases^4", "keywords^5"]}},
                                   {"term": {"keywords": q}}, {"term": {"keywords": q.lower()}}, {"wildcard": {"name_key": f"*{q.lower()}*"}}]
        query["bool"]["minimum_should_match"] = 1
    body = {"size": limit, "_source": ["id"], "query": query,
            "sort": [{"_score": "desc"}, {"modified": {"order": "desc", "unmapped_type": "date"}}, {"doc_id": "asc"}]}
    alias = names(c.cfg, "kb-objects", None)["read"]
    r = c.post(f"/{alias}/_search", body, params={"ignore_unavailable": "true"})
    return [h["_id"] for h in (r.get("hits") or {}).get("hits") or []]


def kpis(c: EsClient | None = None) -> dict[str, Any]:
    c = c or client()
    cfg = c.cfg
    body = {"size": 0, "track_total_hits": True, "aggs": {
        "by_table": {"terms": {"field": "table", "size": 50}},
        "findings": {"filter": {"term": {"table": "active_findings"}}, "aggs": {
            "severity": {"terms": {"field": "severity", "size": 10}}, "kev": {"filter": {"term": {"kev": True}}},
            "exploit": {"filter": {"term": {"exploit_public": True}}}, "open": {"filter": {"terms": {"status": ["novo", "persistente"]}}}}},
        "kb": {"filter": {"term": {"table": "kb_objects"}}, "aggs": {"types": {"terms": {"field": "type", "size": 30}}}},
        "investigations": {"filter": {"term": {"table": "investigations"}}, "aggs": {"verdict": {"terms": {"field": "verdict", "size": 5}}}},
        "mentions30": {"filter": {"bool": {"filter": [{"terms": {"table": ["news_articles", "social_items", "ug_items"]}},
                                                      {"range": {"first_seen": {"gte": "now-30d"}}}]}},
                       "aggs": {"severity": {"terms": {"field": "severity", "size": 10}}}}}}
    alias = _read_aliases(cfg, [t for t, d in ix.all_types().items() if not d["audit"]])
    r = c.post(f"/{alias}/_search", body, params={"ignore_unavailable": "true", "allow_no_indices": "true"})
    a = r.get("aggregations") or {}

    def buckets(x):
        return {b["key"]: b["doc_count"] for b in (x or {}).get("buckets") or []}
    f = a.get("findings") or {}
    return {"documents": ((r.get("hits") or {}).get("total") or {}).get("value", 0) if isinstance((r.get("hits") or {}).get("total"), dict)
            else (r.get("hits") or {}).get("total", 0),
            "by_table": buckets(a.get("by_table")),
            "findings": {"total": f.get("doc_count", 0), "severity": buckets(f.get("severity")), "kev": (f.get("kev") or {}).get("doc_count", 0),
                         "exploit_public": (f.get("exploit") or {}).get("doc_count", 0), "open": (f.get("open") or {}).get("doc_count", 0)},
            "knowledge_types": buckets((a.get("kb") or {}).get("types")),
            "investigations_verdict": buckets((a.get("investigations") or {}).get("verdict")),
            "mentions_30d": {"total": (a.get("mentions30") or {}).get("doc_count", 0), "severity": buckets((a.get("mentions30") or {}).get("severity"))}}


def browse(type_name: str, size: int = 50, after: list | None = None, c: EsClient | None = None) -> dict[str, Any]:
    """Lista documentos de um tipo com paginação ``search_after`` (ordem estável por synced_at + doc_id)."""
    all_t = ix.all_types()
    if type_name not in all_t:
        raise ValueError("Tipo de índice desconhecido.")
    c = c or client()
    body: dict[str, Any] = {"size": max(1, min(500, int(size))), "query": {"match_all": {}},
                            "sort": [{"synced_at": {"order": "desc", "unmapped_type": "date"}}, {"doc_id": "asc"}],
                            "_source": {"excludes": ["data", "search_text"]}}
    if after:
        body["search_after"] = after
    r = c.post(f"/{names(c.cfg, type_name, all_t[type_name]['lifecycle'])['read']}/_search", body, params={"ignore_unavailable": "true"})
    hits = (r.get("hits") or {}).get("hits") or []
    return {"type": type_name, "items": [h.get("_source") for h in hits],
            "next_after": hits[-1].get("sort") if hits and len(hits) == body["size"] else None}


# ----------------------------------------------------------------------------- migração SQLite → Elasticsearch/OpenSearch
def _cutoff(cfg, spec: ix.Spec) -> str | None:
    if not spec.lifecycle or not spec.date_field:
        return None
    return (datetime.now(timezone.utc) - timedelta(days=lifecycle_days(cfg, spec.lifecycle))).isoformat()


def _tables_for(cfg, conn, only: list[str] | None) -> list[ix.Spec]:
    tables, _ = _master(conn)
    out = []
    for t, spec in ix.SPECS.items():
        if t not in tables or (spec.audit and not cfg["audit_mirror"]):
            continue
        if only and t not in only and spec.type not in only:
            continue
        out.append(spec)
    return out


def migration_plan(flavor: str | None = None, only: list[str] | None = None, probe: bool = True) -> dict[str, Any]:
    cfg = esc.config()

    def go(conn):
        conn.executescript(STORAGE_SCHEMA)
        mig = {r["tbl"]: dict(r) for r in conn.execute("SELECT * FROM storage_migration")}
        rows = []
        for spec in _tables_for(cfg, conn, only):
            total = int(conn.execute(f"SELECT COUNT(*) FROM {spec.table}").fetchone()[0])
            done_rowid = int((mig.get(spec.table) or {}).get("last_rowid") or 0)
            pending_rows = int(conn.execute(f"SELECT COUNT(*) FROM {spec.table} WHERE rowid > ?", (done_rowid,)).fetchone()[0])
            cut = _cutoff(cfg, spec)
            old = int(conn.execute(f"SELECT COUNT(*) FROM {spec.table} WHERE {spec.date_field} < ?", (cut,)).fetchone()[0]) if cut else 0
            rows.append({"table": spec.table, "type": spec.type, "label": spec.label, "rows": total, "pending": pending_rows,
                         "already": total - pending_rows, "outside_retention": old,
                         "index": names(cfg, spec.type, spec.lifecycle)["read"], "status": (mig.get(spec.table) or {}).get("status", "pendente")})
        return rows
    plan = _local(go)
    out = {"dry_run": True, "target": flavor_of(flavor), "tables": plan, "rows": sum(r["rows"] for r in plan),
           "pending": sum(r["pending"] for r in plan), "outside_retention": sum(r["outside_retention"] for r in plan),
           "local_only": list(ix.LOCAL_ONLY),
           "notes": ["Somente leitura no SQLite: a migração NUNCA apaga dados locais.",
                     "Idempotente e retomável: _id determinístico + ponto de controle por tabela (rowid).",
                     "Itens de notícias/menções/evidência bruta mais antigos que a retenção (ILM/ISM) não são enviados."]}
    if probe:
        try:
            c = client(flavor)
            out["cluster"] = cluster_info(c)
            out["reachable"] = True
        except StorageError as exc:
            out["reachable"] = False
            out["error"] = {"message": esc.redact(exc), "code": exc.code}
    return out


def migrate(flavor: str | None = None, dry_run: bool = False, batch: int = 500, only: list[str] | None = None,
            reset: bool = False, verify_sample: int = 10, progress=None, c: EsClient | None = None) -> dict[str, Any]:
    """Copia as tabelas de inteligência para o Elasticsearch/OpenSearch. Nunca apaga nada do SQLite."""
    if dry_run:
        return migration_plan(flavor, only)
    if not _MIGRATE_LOCK.acquire(blocking=False):
        raise RuntimeError("Já existe uma migração em andamento.")
    batch = max(1, min(5000, int(batch)))
    try:
        c = c or client(flavor)
        cfg = c.cfg
        _progress.clear()
        _progress.update(running=True, started_at=_now(), table=None, processed=0, total=0, tables_done=[], errors=[])
        try:
            init_report = init(c=c)
        except esc.StorageForbidden:  # chave de uso diário (sem manage_ilm/templates): usa os índices já inicializados
            _ensure_initialized(c)
            init_report = {"created": [], "warnings": ["Sem permissão para atualizar modelos/políticas com esta chave; "
                                                       "usados os índices já inicializados."]}
        from ..db import connection
        with connection() as conn:
            conn.executescript(STORAGE_SCHEMA)
            specs = _tables_for(cfg, conn, only)
            if reset:
                conn.executemany("DELETE FROM storage_migration WHERE tbl=?", [(s.table,) for s in specs])
            _progress["total"] = sum(int(conn.execute(f"SELECT COUNT(*) FROM {s.table}").fetchone()[0]) for s in specs)
        summary = []
        for spec in specs:
            _progress["table"] = spec.table
            res = _migrate_table(c, spec, batch)
            summary.append(res)
            _progress["tables_done"].append(spec.table)
            if progress:
                progress(res)
        aliases = _read_aliases(cfg, sorted({s.type for s in specs} | ({"raw-evidence"} if any(s.derived for s in specs) else set())))
        if aliases:
            c.post(f"/{aliases}/_refresh", params={"ignore_unavailable": "true", "allow_no_indices": "true"})
        verification = verify(c, specs, verify_sample)
        ok = all(v["ok"] for v in verification) and not any(s["errors"] for s in summary)
        _set_state("migrated_at", _now())
        _local(lambda cn: cn.executemany("DELETE FROM storage_state WHERE key=?", [(f"legacy:{s.table}",) for s in specs]))
        out = {"dry_run": False, "ok": ok, "target": c.flavor, "tables": summary, "verification": verification,
               "init": {"created": init_report["created"], "warnings": init_report["warnings"]},
               "totals": {k: sum(s[k] for s in summary) for k in ("rows", "indexed", "newer", "skipped", "errors")}}
        _progress.update(running=False, finished_at=_now(), result={"ok": ok, "totals": out["totals"]})
        return out
    except Exception as exc:
        _progress.update(running=False, finished_at=_now(), error=esc.redact(exc))
        raise
    finally:
        _MIGRATE_LOCK.release()


def _migrate_table(c: EsClient, spec: ix.Spec, batch: int) -> dict[str, Any]:
    from ..db import connection
    cfg = c.cfg
    cut = _cutoff(cfg, spec)
    with connection() as conn:
        row = conn.execute("SELECT * FROM storage_migration WHERE tbl=?", (spec.table,)).fetchone()
        last = int(row["last_rowid"]) if row else 0
        counters = {k: int(row[k]) if row else 0 for k in ("indexed", "skipped", "newer", "errors")}
        total = int(conn.execute(f"SELECT COUNT(*) FROM {spec.table}").fetchone()[0])
        conn.execute("INSERT INTO storage_migration(tbl,last_rowid,rows_total,status,started_at) VALUES (?,?,?,'em andamento',?) "
                     "ON CONFLICT(tbl) DO UPDATE SET rows_total=excluded.rows_total, status='em andamento'", (spec.table, last, total, _now()))
    errors: list[str] = []
    while True:
        with connection() as conn:
            rows = [dict(r) for r in conn.execute(f"SELECT rowid AS _rowid, * FROM {spec.table} WHERE rowid > ? ORDER BY rowid LIMIT ?",
                                                  (last, batch))]
        if not rows:
            break
        actions, now = [], _now()
        for r in rows:
            rowid = r.pop("_rowid")
            _progress["processed"] = _progress.get("processed", 0) + 1
            if cut and str(r.get(spec.date_field) or "9999") < cut:
                counters["skipped"] += 1
                continue
            kv = [r.get(k) for k in spec.key]
            for t, did, doc in ix.build_docs(spec, r, kv, now, cfg["evidence_max_chars"]):
                n = names(cfg, t, ix.all_types()[t]["lifecycle"])
                if spec.audit:
                    actions.append(({"create": {"_index": n["write"], "_id": did}}, doc))
                else:
                    actions.append(({"index": {"_index": n["write"], "_id": did, "version": MIGRATION_VERSION,
                                               "version_type": "external_gte"}}, doc))
            last = rowid
        if actions:
            wanted: dict[str, list[str]] = {}
            for meta, _ in actions:
                t = _type_of(cfg, meta)
                if "index" in meta and ix.all_types().get(t, {}).get("lifecycle"):
                    wanted.setdefault(t, []).append(meta["index"]["_id"])
            located = _locate(c, cfg, wanted)
            for meta, _ in actions:
                op = next(iter(meta))
                key = (_type_of(cfg, meta), meta[op]["_id"])
                if key in located:
                    meta[op]["_index"] = located[key]
            results = send(c, actions, refresh=None)
            for (res, msg), (meta, _) in zip(results, actions):
                if res == "ok":
                    counters["indexed"] += 1
                elif res == "newer":
                    counters["newer"] += 1
                elif res == "retry":
                    raise esc.StorageRateLimited("Cluster recusou itens temporariamente (429/5xx) — rode a migração de novo para retomar.")
                else:
                    counters["errors"] += 1
                    if len(errors) < 20:
                        errors.append(f"{meta[next(iter(meta))]['_id']}: {msg}")
        with connection() as conn:
            conn.execute("UPDATE storage_migration SET last_rowid=?, indexed=?, skipped=?, newer=?, errors=? WHERE tbl=?",
                         (last, counters["indexed"], counters["skipped"], counters["newer"], counters["errors"], spec.table))
    with connection() as conn:
        conn.execute("UPDATE storage_migration SET status=?, finished_at=? WHERE tbl=?",
                     ("concluída com erros" if counters["errors"] else "concluída", _now(), spec.table))
    if errors:
        _progress.setdefault("errors", []).extend(errors[:5])
    return {"table": spec.table, "type": spec.type, "rows": total, **counters, "error_samples": errors}


def _type_of(cfg, meta: dict) -> str:
    idx = next(iter(meta.values()))["_index"]
    base = idx[len(cfg["prefix"]):]
    for suffix in ("-write",):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
    for t in ix.all_types():
        if base == t or base.startswith(t + "-v") or base.startswith(t + "-0"):
            return t
    return base


def verify(c: EsClient, specs: list[ix.Spec], sample: int = 10) -> list[dict[str, Any]]:
    """Contagem de documentos por tabela + checksums de amostra (documento local × _source no cluster)."""
    from ..db import connection
    cfg = c.cfg
    out = []
    for spec in specs:
        cut = _cutoff(cfg, spec)
        with connection() as conn:
            if cut:
                expected = int(conn.execute(f"SELECT COUNT(*) FROM {spec.table} WHERE NOT ({spec.date_field} < ?)", (cut,)).fetchone()[0])
            else:
                expected = int(conn.execute(f"SELECT COUNT(*) FROM {spec.table}").fetchone()[0])
            rowids = [r[0] for r in conn.execute(f"SELECT rowid FROM {spec.table} ORDER BY rowid")]
            pick = sorted({rowids[int(i * (len(rowids) - 1) / max(1, sample - 1))] for i in range(min(sample, len(rowids)))}) if rowids else []
            samples = [dict(r) for r in conn.execute(f"SELECT * FROM {spec.table} WHERE rowid IN ({','.join('?' * len(pick))})", pick)] if pick else []
        alias = names(cfg, spec.type, spec.lifecycle)["read"]
        r = c.post(f"/{alias}/_count", {"query": {"term": {"table": spec.table}}}, params={"ignore_unavailable": "true"})
        es_count = int(r.get("count") or 0)
        mism, now = [], _now()
        if cut:
            samples = [s for s in samples if not str(s.get(spec.date_field) or "9999") < cut]
        local_docs = {}
        for s in samples:
            t, did, doc = ix.build_docs(spec, s, [s.get(k) for k in spec.key], now, cfg["evidence_max_chars"])[0]
            local_docs[did] = doc
        if local_docs:
            rr = c.post(f"/{alias}/_search", {"size": len(local_docs), "query": {"ids": {"values": list(local_docs)}}},
                        params={"ignore_unavailable": "true"})
            got = {h["_id"]: h.get("_source") or {} for h in (rr.get("hits") or {}).get("hits") or []}
            for did, doc in local_docs.items():
                src = got.get(did)
                if src is None:
                    mism.append({"id": did, "problem": "ausente no cluster"})
                elif ix.checksum(src) != doc["checksum"]:
                    mism.append({"id": did, "problem": "conteúdo diferente (alterado depois da cópia? rode a migração de novo)"})
        out.append({"table": spec.table, "index": alias, "expected": expected, "documents": es_count,
                    "sampled": len(local_docs), "mismatches": mism, "ok": es_count == expected and not mism})
    return out


def migration_progress() -> dict[str, Any]:
    return dict(_progress)
