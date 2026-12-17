"""v2.4.2 — "Limpar pesquisas": apaga só o que foi PESQUISADO/COLETADO, mantendo usuários, cofre e configurações.

Usado pelo painel (🔑 Configurações → 🧹 Limpar pesquisas, rotas ``/api/cleanup/*``) e pela linha de comando
(``python -m cti cleanup``). Substitui o script avulso ``limpar_pesquisas.py`` (mesmo mapeamento de categorias/tabelas).

* **Categorias:** os resultados de pesquisas, coletas e varreduras (marcados por padrão) e, opcionais, o grafo de
  conhecimento, os casos de takedown e a fila de envio ao Falcon/Wazuh.
* **Simulação:** contagens por categoria e por tabela, sem apagar nada (``preview``).
* **Execução** (``run``): cópia de segurança do banco SQLite pela API de backup do SQLite
  (``data/backups/cti-backup-AAAAmmdd-HHMMSS.db``, mantém as ``CTI_CLEANUP_KEEP_BACKUPS`` mais recentes, padrão 5),
  exclusão numa única transação ``BEGIN IMMEDIATE``, ``VACUUM`` e registro na auditoria (quem, quando, categorias e
  contagens — nunca o conteúdo).
* **Grafo:** com "manter referência MITRE ATT&CK" (padrão), os objetos, relações, aliases e a proveniência importados do
  ATT&CK ficam; o resto do grafo (objetos, relações, relatórios e inferências) é apagado. Sem a opção, o grafo inteiro
  sai e "Importar MITRE ATT&CK" (Grafo → Administração da base) recarrega o catálogo.
* **Elasticsearch/OpenSearch:** os documentos das tabelas apagadas saem dos índices ``cti-*`` correspondentes por
  ``_delete_by_query`` e as entradas pendentes do outbox dessas tabelas são descartadas; contagens por índice no
  resultado. No grafo com MITRE mantido, as exclusões vão pelo outbox (documento a documento). Com o cluster fora do ar,
  as exclusões ficam na fila do outbox e seguem em "Sincronizar agora".

Nunca apagados: usuários, sessões, auditoria, cofre e chaves, configurações, nomes monitorados, feeds, perfis oficiais,
canais, tecnologias, alvos e escopo autorizado, modelos de takedown, regras YARA, coleções e tokens TAXII e regras de
inferência.
"""
from __future__ import annotations

import os
import re
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

CONFIRM_WORD = "APAGAR"

# (id, rótulo, grupo, tabelas) — mesmo mapeamento do script limpar_pesquisas.py
CATEGORIES: list[dict[str, Any]] = [
    {"id": "investigacoes", "label": "Investigações de IOC e histórico", "group": "resultados", "tables": ["investigations"]},
    {"id": "agente", "label": "Conversas com o agente de IA", "group": "resultados", "tables": ["agent_messages"]},
    {"id": "noticias", "label": "Notícias coletadas", "group": "resultados", "tables": ["news_articles"]},
    {"id": "social", "label": "Redes sociais e páginas encontradas", "group": "resultados", "tables": ["social_items"]},
    {"id": "vazamentos", "label": "Vazamentos e dark web encontrados", "group": "resultados", "tables": ["ug_items"]},
    {"id": "postura", "label": "Postura externa (varreduras e achados)", "group": "resultados",
     "tables": ["posture_scans", "posture_findings", "posture_assets"]},
    {"id": "varreduras_ativas", "label": "Varreduras ativas (naabu, httpx, nuclei)", "group": "resultados",
     "tables": ["active_runs", "active_run_findings", "active_findings", "active_assets", "active_cache"]},
    {"id": "spiderfoot", "label": "SpiderFoot (varreduras e achados)", "group": "resultados",
     "tables": ["spiderfoot_scans", "spiderfoot_scan_findings", "spiderfoot_findings"]},
    {"id": "tls", "label": "TLS (tlsx)", "group": "resultados", "tables": ["tls_runs", "tls_hosts"]},
    {"id": "uncover", "label": "Buscas uncover", "group": "resultados", "tables": ["uncover_searches", "uncover_results"]},
    {"id": "asnmap", "label": "Sugestões do asnmap", "group": "resultados", "tables": ["asn_suggestions"]},
    {"id": "caches", "label": "Caches (Shodan, vulnx)", "group": "resultados", "tables": ["shodan_cache", "vulnx_cache"]},
    {"id": "feeds_execucoes", "label": "Execuções de feeds", "group": "resultados", "tables": ["feed_runs"]},
    {"id": "notify", "label": "Mensagens do notify", "group": "resultados", "tables": ["notify_messages", "notify_events"]},
    {"id": "decaimento", "label": "Envelhecimento de IOCs", "group": "resultados", "tables": ["ioc_decay"]},
    {"id": "inferencia_execucoes", "label": "Execuções de inferência", "group": "resultados", "tables": ["inference_runs"]},
    {"id": "grafo", "label": "Grafo de conhecimento (objetos, relações, relatórios, inferências)", "group": "grafo",
     "tables": ["kb_inferences", "kb_report_refs", "kb_relationships", "kb_aliases", "kb_objects"]},
    {"id": "takedown", "label": "Casos de takedown", "group": "takedown", "tables": ["td_events", "td_cases"]},
    {"id": "fila", "label": "Fila de envio ao Falcon/Wazuh", "group": "fila", "tables": ["push_queue"]},
]
BY_ID = {c["id"]: c for c in CATEGORIES}
DEFAULT_IDS = [c["id"] for c in CATEGORIES if c["group"] == "resultados"]
GROUP_LABELS = {"resultados": "Resultados de pesquisas, coletas e varreduras", "grafo": "Grafo de conhecimento",
                "takedown": "Takedown", "fila": "Fila de envio"}
KEPT_TEXT = ("usuários, cofre e chaves, configurações, nomes monitorados, feeds, alvos e escopo autorizado, "
             "modelos de takedown, regras YARA, TAXII")
# Tabelas que a limpeza NUNCA altera (conferido nos testes).
NEVER_TABLES = (
    "auth_users", "auth_sessions", "auth_failures", "auth_audit", "active_audit", "secrets_vault", "vault_meta",
    "integration_settings", "active_settings", "shodan_settings", "shodan_usage", "decay_settings", "td_settings",
    "news_terms", "news_feeds", "social_official", "tg_channels", "tech_watch", "posture_targets", "spiderfoot_scope",
    "spiderfoot_meta", "td_templates", "yara_rules", "taxii_collections", "taxii_settings", "taxii_tokens", "feeds",
    "inference_rules")
KB_TABLES = ("kb_inferences", "kb_report_refs", "kb_relationships", "kb_aliases", "kb_objects")
ATTACK_META_KEYS = ("attack_import", "attack_tactics")

_RUN_LOCK = threading.Lock()


class CleanupError(Exception):
    """Erro de entrada (categorias inválidas, confirmação ausente)."""


class CleanupBusy(Exception):
    """Coleta/varredura em andamento ou banco em uso (HTTP 409)."""


# ----------------------------------------------------------------------------- categorias
def resolve(categories: list[str] | str | None) -> list[str]:
    """Normaliza a seleção (lista ou texto separado por vírgulas). ``None`` = padrão (todos os resultados)."""
    if categories is None:
        return list(DEFAULT_IDS)
    if isinstance(categories, str):
        categories = [x for x in categories.split(",")]
    out: list[str] = []
    for raw in categories:
        cid = str(raw or "").strip().lower()
        if not cid:
            continue
        if cid in ("resultados", "padrao", "padrão"):
            out += [x for x in DEFAULT_IDS if x not in out]
            continue
        if cid not in BY_ID:
            raise CleanupError(f"Categoria desconhecida: {cid[:40]}. Use: {', '.join(BY_ID)}.")
        if cid not in out:
            out.append(cid)
    return [c["id"] for c in CATEGORIES if c["id"] in out]


def db_path(path: Path | str | None = None) -> Path:
    if path:
        return Path(path)
    from .config import settings
    return settings().db_path


def keep_backups() -> int:
    try:
        return max(1, min(100, int(os.getenv("CTI_CLEANUP_KEEP_BACKUPS", "5"))))
    except ValueError:
        return 5


def backups_dir(path: Path) -> Path:
    return path.parent / "backups"


# ----------------------------------------------------------------------------- MITRE ATT&CK (referência)
def _mitre_id() -> str:
    from .knowledge.store import MITRE_IDENTITY
    return MITRE_IDENTITY


def _kept_obj() -> str:
    m = _mitre_id()
    return f"SELECT id FROM kb_objects WHERE origin='mitre' OR created_by_ref='{m}' OR id='{m}'"


def _kept_rel() -> str:
    k = _kept_obj()
    return f"SELECT id FROM kb_relationships WHERE origin='mitre' AND source_ref IN ({k}) AND target_ref IN ({k})"


def _kb_where(table: str) -> str:
    """Condição das linhas APAGADAS de cada tabela do grafo quando a referência MITRE é mantida."""
    k = _kept_obj()
    if table == "kb_objects":
        return f"id NOT IN ({k})"
    if table == "kb_relationships":
        return f"id NOT IN ({_kept_rel()})"
    if table == "kb_report_refs":
        return f"NOT (report_id IN ({k}) AND (ref_id IN ({k}) OR ref_id IN ({_kept_rel()})))"
    if table == "kb_aliases":
        return f"object_id NOT IN ({k})"
    return "1=1"  # kb_inferences: sempre apagadas (derivadas)


def _partial(table: str, keep_mitre: bool, kb_ready: bool) -> bool:
    return keep_mitre and kb_ready and table in KB_TABLES and table != "kb_inferences"


def _where(table: str, keep_mitre: bool) -> str:
    return _kb_where(table) if keep_mitre and table in KB_TABLES else "1=1"


# ----------------------------------------------------------------------------- jobs em andamento
def running_jobs(conn: sqlite3.Connection | None = None, stale_hours: float | None = None) -> list[str]:
    """Coletas/varreduras em andamento (estado em memória deste processo + execuções recentes marcadas no banco)."""
    jobs: list[str] = []
    for t in threading.enumerate():
        n = t.name or ""
        if not t.is_alive():
            continue
        if n.startswith("cti-ativo-"):
            jobs.append(f"varredura ativa ({n[10:]})")
        elif n.startswith("cti-tlsx-"):
            jobs.append(f"varredura TLS ({n[9:]})")
        elif n == "cti-storage-migrate":
            jobs.append("migração para o Elasticsearch/OpenSearch")
    try:
        from . import feeds
        if feeds._running:
            jobs.append(f"importação de feed ({len(feeds._running)})")
    except Exception:  # noqa: BLE001 - módulo opcional
        pass
    try:
        from .knowledge import inference
        if inference._lock.locked():
            jobs.append("motor de inferência")
    except Exception:  # noqa: BLE001
        pass
    try:
        from .storage import elasticsearch as es
        if es.migration_progress().get("running") and "migração para o Elasticsearch/OpenSearch" not in jobs:
            jobs.append("migração para o Elasticsearch/OpenSearch")
    except Exception:  # noqa: BLE001
        pass
    if conn is not None:
        hours = stale_hours if stale_hours is not None else float(os.getenv("CTI_CLEANUP_STALE_HOURS", "6") or 6)
        since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat(timespec="seconds")
        tables = _tables(conn)
        for t, label in (("active_runs", "varredura ativa"), ("tls_runs", "varredura TLS"), ("feed_runs", "importação de feed")):
            if t not in tables:
                continue
            try:
                n = conn.execute(f'SELECT COUNT(*) FROM "{t}" WHERE status=\'em andamento\' AND started_at >= ?', (since,)).fetchone()[0]
            except sqlite3.OperationalError:
                continue
            if n and not any(j.startswith(label) for j in jobs):
                jobs.append(f"{label} (registrada no banco)")
    return jobs


# ----------------------------------------------------------------------------- contagens
def _tables(conn) -> set[str]:
    return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def _count(conn, table: str, where: str = "1=1") -> int:
    return int(conn.execute(f'SELECT COUNT(*) FROM "{table}" WHERE {where}').fetchone()[0])


def _open(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    return conn


def _plan(conn, selected: list[str], keep_mitre: bool) -> list[dict[str, Any]]:
    existing = _tables(conn)
    kb_ready = "kb_objects" in existing and "kb_relationships" in existing
    out = []
    for c in CATEGORIES:
        rows: dict[str, int] = {}
        kept = 0
        for t in c["tables"]:
            if t not in existing:
                continue
            km = _partial(t, keep_mitre, kb_ready)
            rows[t] = _count(conn, t, _where(t, km))
            if km:
                kept += _count(conn, t) - rows[t]
        item = {"id": c["id"], "label": c["label"], "group": c["group"], "selected": c["id"] in selected,
                "default": c["group"] == "resultados", "tables": rows, "count": sum(rows.values())}
        if c["id"] == "grafo":
            item["mitre_kept"] = kept if keep_mitre else 0
            item["keep_mitre"] = bool(keep_mitre)
        out.append(item)
    return out


def _cluster_counts(selected_tables: set[str]) -> dict[str, Any] | None:
    from .storage import is_cluster
    if not is_cluster():
        return None
    from .storage import elasticsearch as es, es_indices as ix
    info: dict[str, Any] = {"backend": os.getenv("CTI_STORAGE_BACKEND", "").lower(), "indices": {}}
    try:
        c = es.client()
        for t in sorted(selected_tables):
            spec = ix.SPECS.get(t)
            if not spec or spec.audit:
                continue
            alias = c.cfg["prefix"] + spec.type
            r = c.post(f"/{alias}/_count", {"query": {"term": {"table": t}}}, params={"ignore_unavailable": "true"})
            info["indices"][alias] = info["indices"].get(alias, 0) + int((r or {}).get("count") or 0)
        info["reachable"] = True
    except Exception as exc:  # noqa: BLE001 - a simulação não depende do cluster
        from .storage.es_client import redact
        info.update(reachable=False, error=redact(exc)[:240])
    return info


def preview(categories: list[str] | str | None = None, keep_mitre: bool = True, path: Path | str | None = None) -> dict[str, Any]:
    """Simulação: contagens de TODAS as categorias (``selected`` indica a seleção) e total da seleção. Nada é apagado."""
    selected = resolve(categories)
    p = db_path(path)
    from .db import init_db
    init_db(p)
    conn = _open(p)
    try:
        cats = _plan(conn, selected, keep_mitre)
        jobs = running_jobs(conn)
    finally:
        conn.close()
    tables = {t for c in cats if c["selected"] for t in c["tables"]}
    return {"database": p.name, "categories": cats, "selected": selected, "keep_mitre": bool(keep_mitre),
            "total": sum(c["count"] for c in cats if c["selected"]), "kept": KEPT_TEXT, "confirm_word": CONFIRM_WORD,
            "groups": GROUP_LABELS, "running_jobs": jobs, "keep_backups": keep_backups(),
            "storage": _cluster_counts(tables)}


# ----------------------------------------------------------------------------- backup
_BACKUP_RE = re.compile(r"^cti-backup-(\d{8}-\d{6})(?:-(\d+))?\.db$")


def _backup_key(f: Path) -> tuple[str, int]:
    m = _BACKUP_RE.match(f.name)
    return (m.group(1), int(m.group(2) or 1)) if m else ("", 0)


def backup(path: Path | str | None = None, keep: int | None = None) -> dict[str, Any]:
    """Cópia consistente pela API de backup do SQLite; mantém só as ``keep`` mais recentes."""
    p = db_path(path)
    d = backups_dir(p)
    d.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    dest = d / f"cti-backup-{stamp}.db"
    n = 2
    while dest.exists():
        dest = d / f"cti-backup-{stamp}-{n}.db"
        n += 1
    src = sqlite3.connect(p, timeout=10)
    dst = sqlite3.connect(dest)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    try:
        os.chmod(dest, 0o600)
    except OSError:
        pass
    keep = keep or keep_backups()
    files = sorted((f for f in d.glob("cti-backup-*.db") if _BACKUP_RE.match(f.name)), key=_backup_key)
    removed = []
    for old in files[:-keep] if len(files) > keep else []:
        try:
            old.unlink()
            removed.append(old.name)
        except OSError:
            pass
    return {"path": str(dest), "name": dest.name, "dir": str(d), "size": dest.stat().st_size, "removed": removed, "keep": keep}


# ----------------------------------------------------------------------------- execução
def _es_prepare(conn) -> bool:
    from .storage import is_cluster
    if not is_cluster():
        return False
    from .storage import elasticsearch as es
    es.wire(conn)  # gatilhos do outbox presentes: as exclusões parciais (grafo com MITRE) seguem por eles
    return True


def _es_apply(conn, full: list[str], partial: list[str], first_seq: int, started: str) -> dict[str, Any]:
    """Depois do COMMIT local: _delete_by_query nos índices das tabelas apagadas por completo e envio do outbox."""
    from .storage import elasticsearch as es, es_indices as ix
    from .storage.es_client import redact
    full_synced = [t for t in full if t in ix.SPECS and not ix.SPECS[t].audit]
    out: dict[str, Any] = {"backend": os.getenv("CTI_STORAGE_BACKEND", "").lower(), "indices": {}, "queued": 0, "errors": []}
    try:
        c = es.client()
        c.get("/_cluster/health")
        reachable = True
    except Exception as exc:  # noqa: BLE001
        reachable = False
        out["errors"].append(redact(exc)[:240])
    if reachable and full_synced:
        prefix = c.cfg["prefix"]
        jobs: list[tuple[str, dict[str, Any]]] = []
        for t in full_synced:
            jobs.append((prefix + ix.SPECS[t].type, {"term": {"table": t}}))
        raw_src = [t for t in ("active_findings", "posture_findings") if t in full_synced]
        if raw_src:
            jobs.append((prefix + "raw-evidence", {"terms": {"source_table": raw_src}}))
        done_tables: list[str] = []
        for alias, q in jobs:
            body = {"query": {"bool": {"filter": [q, {"range": {"synced_at": {"lte": started}}}]}}}
            try:
                c.post(f"/{alias}/_refresh", params={"ignore_unavailable": "true"})
                r = c.post(f"/{alias}/_delete_by_query", body,
                           params={"conflicts": "proceed", "refresh": "true", "ignore_unavailable": "true"})
                out["indices"][alias] = out["indices"].get(alias, 0) + int((r or {}).get("deleted") or 0)
                if (r or {}).get("failures"):
                    out["errors"].append(f"{alias}: {len(r['failures'])} falha(s) no _delete_by_query")
                elif "term" in q:
                    done_tables.append(q["term"]["table"])
            except Exception as exc:  # noqa: BLE001 - mantém as exclusões na fila do outbox
                out["errors"].append(f"{alias}: {redact(exc)[:200]}")
        if done_tables:
            marks = ",".join("?" * len(done_tables))
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(f"DELETE FROM storage_outbox WHERE tbl IN ({marks})", done_tables)
            conn.execute(f"DELETE FROM storage_deadletter WHERE tbl IN ({marks})", done_tables)
            conn.execute(f"DELETE FROM storage_state WHERE key IN ({','.join('?' * len(done_tables))})",
                         [f"legacy:{t}" for t in done_tables])
            conn.execute("COMMIT")
    if partial:
        from .storage import es_client as esc
        prefix = esc.config()["prefix"]
        rows = conn.execute(f"SELECT tbl, COUNT(*) FROM storage_outbox WHERE seq > ? AND op='D' AND tbl IN ({','.join('?' * len(partial))}) GROUP BY tbl",
                            [first_seq, *partial]).fetchall()
        out["queued"] = sum(int(n) for _, n in rows)
        for t, n in rows:  # grafo com MITRE mantido: exclusões documento a documento pelo outbox
            if t in ix.SPECS:
                alias = prefix + ix.SPECS[t].type
                out["indices"][alias] = out["indices"].get(alias, 0) + int(n)
    if reachable:
        try:
            for _ in range(50):
                r = es.flush()
                if not r.get("sent") or not r.get("pending"):
                    break
            out["flush"] = {"pending": r.get("pending", 0), "dead": r.get("dead", 0)}
        except Exception as exc:  # noqa: BLE001
            out["errors"].append(redact(exc)[:240])
    out["pending"] = int(conn.execute("SELECT COUNT(*) FROM storage_outbox").fetchone()[0])
    out["reachable"] = reachable
    return out


def run(categories: list[str] | str | None = None, keep_mitre: bool = True, make_backup: bool = True,
        actor: str | None = None, ip: str | None = None, path: Path | str | None = None,
        check_jobs: bool = True) -> dict[str, Any]:
    """Apaga as categorias escolhidas numa única transação (com backup antes e VACUUM depois)."""
    selected = resolve(categories)
    if not selected:
        raise CleanupError("Escolha ao menos uma categoria.")
    if not _RUN_LOCK.acquire(blocking=False):
        raise CleanupBusy("Outra limpeza já está em andamento.")
    try:
        return _run(selected, keep_mitre, make_backup, actor, ip, db_path(path), check_jobs)
    finally:
        _RUN_LOCK.release()


def _run(selected, keep_mitre, make_backup, actor, ip, p: Path, check_jobs) -> dict[str, Any]:
    from . import auth
    from .db import init_db
    init_db(p)
    t0 = time.time()
    conn = _open(p)
    try:
        if check_jobs:
            jobs = running_jobs(conn)
            if jobs:
                raise CleanupBusy("Há coleta/varredura em andamento: " + "; ".join(jobs[:4]) + ". Aguarde terminar e tente de novo.")
        cluster = _es_prepare(conn)
        info = backup(p) if make_backup else None
        existing = _tables(conn)
        kb_ready = "kb_objects" in existing and "kb_relationships" in existing
        first_seq = 0
        if cluster and "storage_outbox" in existing:
            first_seq = int(conn.execute("SELECT COALESCE(MAX(seq),0) FROM storage_outbox").fetchone()[0])
        try:
            conn.execute("BEGIN IMMEDIATE")
        except sqlite3.OperationalError as exc:
            raise CleanupBusy("O banco está em uso por outra escrita. Tente de novo em instantes "
                              "(ou pare o CTI antes de usar a linha de comando).") from exc
        per_table: dict[str, int] = {}
        per_cat: dict[str, int] = {}
        full: list[str] = []
        partial: list[str] = []
        try:
            for cid in selected:
                n = 0
                for t in BY_ID[cid]["tables"]:
                    if t not in existing:
                        continue
                    km = _partial(t, keep_mitre, kb_ready)
                    cur = conn.execute(f'DELETE FROM "{t}" WHERE {_where(t, km)}')
                    per_table[t] = max(0, cur.rowcount)
                    n += per_table[t]
                    (partial if km else full).append(t)
                per_cat[cid] = n
            if "grafo" in selected and not keep_mitre and "kb_meta" in existing:
                conn.execute(f"DELETE FROM kb_meta WHERE key IN ({','.join('?' * len(ATTACK_META_KEYS))})", ATTACK_META_KEYS)
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        # documentos sincronizados até o COMMIT pertencem a linhas apagadas; os posteriores, a linhas novas (mantidas)
        started = datetime.now(timezone.utc).isoformat(timespec="seconds")
        storage = _es_apply(conn, full, partial, first_seq, started) if cluster else None
        try:
            conn.execute("VACUUM")
            vacuum = True
        except sqlite3.OperationalError:  # outra conexão aberta no momento: o espaço é recuperado na próxima limpeza
            vacuum = False
    finally:
        conn.close()
    total = sum(per_cat.values())
    result = {"ok": True, "categories": selected, "deleted": per_cat, "tables": per_table, "total": total,
              "keep_mitre": bool(keep_mitre) if "grafo" in selected else None,
              "backup": info["path"] if info else None, "backup_name": info["name"] if info else None,
              "backup_dir": info["dir"] if info else None, "backup_display": _display(info["path"]) if info else None, "backups_removed": info["removed"] if info else [],
              "vacuum": vacuum, "storage": storage, "seconds": round(time.time() - t0, 2), "kept": KEPT_TEXT}
    detail = (f"categorias: {','.join(f'{c}={per_cat[c]}' for c in selected)}; total {total}"
              + ("; MITRE mantido" if "grafo" in selected and keep_mitre else "")
              + (f"; backup {info['name']}" if info else "; sem backup"))
    try:
        auth.audit("limpeza_pesquisas", actor or "CLI", ip or "local", "success", detail[:300])
    except Exception:  # noqa: BLE001 - a limpeza já foi confirmada; a auditoria não pode desfazê-la
        pass
    return result


def _display(path: str) -> str:
    """Caminho do backup para exibir: relativo à pasta do CTI quando estiver dentro dela (ex.: data/backups/…)."""
    try:
        from .config import settings
        return Path(path).resolve().relative_to(Path(settings().root).resolve()).as_posix()
    except (ValueError, OSError):
        return str(path)


def audit_failure(reason: str, actor: str | None, ip: str | None) -> None:
    try:
        from . import auth
        auth.audit("limpeza_pesquisas", actor or "CLI", ip or "local", "refused", reason[:300])
    except Exception:  # noqa: BLE001
        pass
