"""v2.4.2: "Limpar pesquisas" — apaga só o que foi pesquisado/coletado (módulo, API, CLI e painel).

Roda também com CTI_TEST_STORAGE=elasticsearch|opensearch (cluster SIMULADO): o conftest confere, ao fim de cada teste,
que o nº de documentos no cluster é igual ao nº de linhas no SQLite em cada tabela de inteligência.
"""
import hashlib
import io
import json
import os
import sqlite3
import sys
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cti import auth, cleanup
from cti.api import app
from cti.db import connection
from cti.knowledge.store import MITRE_IDENTITY

ROOT = Path(__file__).resolve().parents[1]
ANALYST, ANALYST_PW = "ana.analista", "Frase-senha-analista-2026"


def _modules():
    from cti import (active_findings, asnmap, feeds, intstate, news, notify, push_queue, shodan_api, social, spiderfoot, takedown,
                     taxii_server, tlsx_posture, uncover, underground, vulnx, yara_rules)
    from cti.knowledge import decay, inference, store
    return [store, inference, decay, active_findings, asnmap, feeds, intstate, news, notify, push_queue, shodan_api, social,
            spiderfoot, takedown, taxii_server, tlsx_posture, uncover, underground, vulnx, yara_rules]


def _fill(conn, table, n, start=0):
    cols = conn.execute(f'PRAGMA table_info("{table}")').fetchall()
    names = [c[1] for c in cols]
    for i in range(start, start + n):
        vals = []
        for c in cols:
            name, typ = c[1], (c[2] or "").upper()
            if typ.startswith("INT") or typ in ("REAL", "NUMERIC"):
                vals.append(i + 1 if c[5] else 1)
            elif name.endswith("_json"):
                vals.append("{}")
            else:
                vals.append(f"{table}-{name}-{i}")
        conn.execute(f'INSERT INTO "{table}"({",".join(names)}) VALUES ({",".join("?" * len(names))})', vals)


def _kb(conn):
    obj = ("INSERT INTO kb_objects(id,type,name,name_key,created,modified,confidence,tlp,created_by_ref,first_seen,last_seen,origin,data_json) "
           "VALUES (?,?,?,?,'2026-01-01','2026-01-01',80,'TLP:CLEAR',?,NULL,NULL,?,'{}')")
    conn.execute(obj, (MITRE_IDENTITY, "identity", "The MITRE Corporation", "mitre", None, "fonte"))
    for oid, typ, origin, by in (("attack-pattern--t1", "attack-pattern", "mitre", MITRE_IDENTITY),
                                 ("intrusion-set--g1", "intrusion-set", "mitre", MITRE_IDENTITY),
                                 ("report--mitre", "report", "mitre", MITRE_IDENTITY),
                                 ("intrusion-set--rw", "intrusion-set", "ransomware.live", None),
                                 ("ipv4-addr--x", "ipv4-addr", "cti", None),
                                 ("report--rw", "report", "ransomware.live", None)):
        conn.execute(obj, (oid, typ, oid, oid, by, origin))
    rel = ("INSERT INTO kb_relationships(id,type,relationship_type,source_ref,target_ref,created,modified,confidence,tlp,unverified,origin,data_json) "
           "VALUES (?,'relationship',?,?,?,'2026-01-01','2026-01-01',70,'TLP:CLEAR',0,?,'{}')")
    conn.execute(rel, ("relationship--m1", "uses", "intrusion-set--g1", "attack-pattern--t1", "mitre"))
    conn.execute(rel, ("relationship--r1", "uses", "intrusion-set--rw", "attack-pattern--t1", "ransomware.live"))
    conn.execute(rel, ("relationship--i1", "related-to", "ipv4-addr--x", "intrusion-set--rw", "inferencia"))
    ref = "INSERT INTO kb_report_refs(report_id,ref_id,confidence,evidence,added_at) VALUES (?,?,80,'e','2026-01-01')"
    for r, x in (("report--mitre", "attack-pattern--t1"), ("report--mitre", "relationship--m1"), ("report--rw", "intrusion-set--rw"),
                 ("report--rw", "relationship--r1"), ("report--mitre", "relationship--r1")):
        conn.execute(ref, (r, x))
    for a, o in (("t1", "attack-pattern--t1"), ("g1", "intrusion-set--g1"), ("rw", "intrusion-set--rw")):
        conn.execute("INSERT INTO kb_aliases(alias,object_id) VALUES (?,?)", (a, o))
    conn.execute("INSERT INTO kb_inferences(rel_id,rule_id,derived_at,source_edges_json,explanation) VALUES "
                 "('relationship--i1','r1','2026-01-01','[]','x')")
    conn.execute("INSERT OR REPLACE INTO kb_meta(key,value) VALUES ('attack_import','{\"version\": \"16\"}')")


KEEP = [t for t in cleanup.NEVER_TABLES if not t.startswith("auth_")]


def seed(n=2):
    """Banco com 'n' linhas em cada tabela pesquisada + listas/configurações que nunca podem ser apagadas."""
    from cti import vault
    with connection() as conn:
        from cti import external_posture
        for m in _modules():
            conn.executescript(m.SCHEMA)
        external_posture._schema(conn)
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for c in cleanup.CATEGORIES:
            for t in c["tables"]:
                if t in tables and t not in cleanup.KB_TABLES:
                    _fill(conn, t, n)
        _kb(conn)
        for t in KEEP:
            if t in tables and t not in ("inference_rules", "spiderfoot_meta", "secrets_vault", "vault_meta"):
                _fill(conn, t, 1, start=100)
    if not vault.is_initialized():
        token = vault.initialize("Senha-do-cofre-de-teste-2026")
        vault.set_secret(token, "VT_API_KEY", "chave-de-teste-123456")
    auth.create_user("admin.teste", "Senha-de-teste-2026!", "admin") if auth.needs_bootstrap() else None


def snapshot(tables):
    out = {}
    with connection() as conn:
        have = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for t in tables:
            if t in have:
                rows = [tuple(r) for r in conn.execute(f'SELECT * FROM "{t}" ORDER BY rowid')]
                out[t] = hashlib.sha256(repr(rows).encode()).hexdigest() + f":{len(rows)}"
    return out


def counts(tables):
    with connection() as conn:
        return {t: conn.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0] for t in tables}


def test_preview_counts_per_category_and_nothing_deleted():
    seed(3)
    before = counts(["investigations", "news_articles", "kb_objects", "td_cases", "push_queue"])
    p = cleanup.preview()
    cats = {c["id"]: c for c in p["categories"]}
    assert set(cats) == set(cleanup.BY_ID) and p["selected"] == cleanup.DEFAULT_IDS
    assert cats["investigacoes"]["count"] == 3 and cats["investigacoes"]["selected"] and cats["investigacoes"]["default"]
    assert cats["postura"]["count"] == 9 and cats["postura"]["tables"] == {"posture_scans": 3, "posture_findings": 3, "posture_assets": 3}
    assert not cats["grafo"]["selected"] and not cats["takedown"]["selected"] and not cats["fila"]["selected"]
    assert cats["takedown"]["count"] == 6 and cats["fila"]["count"] == 3
    # grafo com MITRE mantido: 4 objetos (identidade MITRE, técnica, grupo, relatório MITRE) ficam
    assert cats["grafo"]["keep_mitre"] and cats["grafo"]["mitre_kept"] > 0
    assert cats["grafo"]["tables"]["kb_objects"] == 3 and cats["grafo"]["tables"]["kb_relationships"] == 2
    assert p["total"] == sum(c["count"] for c in p["categories"] if c["selected"])
    assert "TAXII" in p["kept"] and "regras YARA" in p["kept"] and p["confirm_word"] == "APAGAR"
    full = cleanup.preview(["grafo"], keep_mitre=False)
    g = next(c for c in full["categories"] if c["id"] == "grafo")
    assert g["tables"]["kb_objects"] == 7 and g["mitre_kept"] == 0 and full["total"] == g["count"]
    with pytest.raises(cleanup.CleanupError):
        cleanup.preview(["investigacoes", "usuarios"])
    assert counts(list(before)) == before


def test_run_deletes_only_selected_and_never_touches_kept(tmp_path):
    seed(2)
    keep_before = snapshot(KEEP + ["auth_users", "kb_meta"])
    assert keep_before["secrets_vault"].endswith(":1") and keep_before["auth_users"].endswith(":1")
    res = cleanup.run(["investigacoes", "noticias", "varreduras_ativas"], actor="teste", ip="127.0.0.1")
    assert res["ok"] and res["deleted"] == {"investigacoes": 2, "noticias": 2, "varreduras_ativas": 10} and res["total"] == 14
    after = counts(["investigations", "news_articles", "active_findings", "active_cache", "social_items", "ug_items", "kb_objects",
                    "td_cases", "push_queue", "spiderfoot_findings"])
    assert after["investigations"] == after["news_articles"] == after["active_findings"] == after["active_cache"] == 0
    assert after["social_items"] == after["ug_items"] == after["td_cases"] == after["push_queue"] == after["spiderfoot_findings"] == 2
    assert after["kb_objects"] == 7
    assert snapshot(KEEP + ["auth_users", "kb_meta"]) == keep_before
    # auditoria: quem, categorias e contagens — sem conteúdo
    row = auth.list_audit(5)[0]
    assert row["event"] == "limpeza_pesquisas" and row["username"] == "teste" and row["outcome"] == "success"
    assert "investigacoes=2" in row["detail"] and "noticias=2" in row["detail"] and "news_articles-" not in row["detail"]
    # padrão: todos os resultados; nada do grafo/takedown/fila
    res = cleanup.run(None)
    assert set(res["categories"]) == set(cleanup.DEFAULT_IDS)
    left = counts(["social_items", "ug_items", "posture_findings", "shodan_cache", "vulnx_cache", "feed_runs", "ioc_decay",
                   "inference_runs", "notify_events", "tls_hosts", "uncover_results", "asn_suggestions", "agent_messages"])
    assert set(left.values()) == {0}, left
    assert counts(["kb_objects", "td_cases", "td_events", "push_queue"]) == {"kb_objects": 7, "td_cases": 2, "td_events": 2, "push_queue": 2}
    assert snapshot(KEEP + ["auth_users", "kb_meta"]) == keep_before
    from cti import vault
    tok = vault.login("Senha-do-cofre-de-teste-2026")
    assert vault.get_secret(tok, "VT_API_KEY") == "chave-de-teste-123456"


def test_graph_keeps_mitre_reference_when_option_on():
    seed(1)
    res = cleanup.run(["grafo"], keep_mitre=True)
    assert res["keep_mitre"] is True
    with connection() as conn:
        objs = {r[0] for r in conn.execute("SELECT id FROM kb_objects")}
        rels = {r[0] for r in conn.execute("SELECT id FROM kb_relationships")}
        refs = {tuple(r) for r in conn.execute("SELECT report_id, ref_id FROM kb_report_refs")}
        aliases = {r[0] for r in conn.execute("SELECT alias FROM kb_aliases")}
        inf = conn.execute("SELECT COUNT(*) FROM kb_inferences").fetchone()[0]
        meta = conn.execute("SELECT COUNT(*) FROM kb_meta WHERE key='attack_import'").fetchone()[0]
    assert objs == {MITRE_IDENTITY, "attack-pattern--t1", "intrusion-set--g1", "report--mitre"}
    assert rels == {"relationship--m1"} and aliases == {"t1", "g1"} and inf == 0 and meta == 1
    assert refs == {("report--mitre", "attack-pattern--t1"), ("report--mitre", "relationship--m1")}
    assert res["deleted"]["grafo"] == 3 + 2 + 3 + 1 + 1
    # sem a opção: grafo inteiro e a marca de importação do ATT&CK ("Importar MITRE ATT&CK" recarrega)
    cleanup.run(["grafo"], keep_mitre=False)
    assert counts(list(cleanup.KB_TABLES)) == {t: 0 for t in cleanup.KB_TABLES}
    with connection() as conn:
        assert conn.execute("SELECT COUNT(*) FROM kb_meta WHERE key='attack_import'").fetchone()[0] == 0


def test_takedown_and_queue_only_when_selected():
    seed(2)
    cleanup.run(["takedown"])
    assert counts(["td_cases", "td_events", "td_templates", "push_queue", "investigations"]) == {
        "td_cases": 0, "td_events": 0, "td_templates": 1, "push_queue": 2, "investigations": 2}
    cleanup.run(["fila"])
    assert counts(["push_queue", "investigations"]) == {"push_queue": 0, "investigations": 2}


def test_backup_created_with_sqlite_api_and_rotated(monkeypatch):
    seed(1)
    monkeypatch.setenv("CTI_CLEANUP_KEEP_BACKUPS", "2")
    db = cleanup.db_path()
    paths = []
    for _ in range(3):
        paths.append(cleanup.run(["agente"])["backup"])
    bdir = db.parent / "backups"
    files = sorted(p.name for p in bdir.glob("cti-backup-*.db"))
    assert len(files) == 2 and Path(paths[-1]).name in files and Path(paths[0]).name not in files
    assert all(Path(p).name.startswith("cti-backup-") and Path(p).parent == bdir for p in paths)
    # a cópia é um banco SQLite íntegro com os dados de ANTES da limpeza
    b = sqlite3.connect(paths[-1])
    assert b.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert b.execute("SELECT COUNT(*) FROM investigations").fetchone()[0] == 1
    b.close()
    r = cleanup.run(["investigacoes"], make_backup=False)
    assert r["backup"] is None and len(list(bdir.glob("cti-backup-*.db"))) == 2


def test_running_job_blocks_cleanup(monkeypatch):
    seed(1)
    stop = threading.Event()
    t = threading.Thread(target=stop.wait, name="cti-ativo-teste123", daemon=True)
    t.start()
    try:
        assert any("varredura ativa" in j for j in cleanup.running_jobs())
        with pytest.raises(cleanup.CleanupBusy):
            cleanup.run(["investigacoes"])
    finally:
        stop.set(); t.join()
    with connection() as conn:  # execução recente marcada "em andamento" no banco (outro processo)
        conn.execute("UPDATE active_runs SET status='em andamento', started_at=?",
                     (time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()),))
    assert cleanup.running_jobs(sqlite3.connect(cleanup.db_path()))
    with pytest.raises(cleanup.CleanupBusy):
        cleanup.run(["investigacoes"])
    assert counts(["investigations"]) == {"investigations": 1}


# ----------------------------------------------------------------------------- API
def test_api_preview_and_run_with_confirmation():
    seed(2)
    with TestClient(app) as client:
        r = client.get("/api/cleanup/preview")
        assert r.status_code == 200 and r.json()["total"] > 0
        r = client.get("/api/cleanup/preview?categories=investigacoes,grafo&keep_mitre=false")
        body = r.json()
        assert r.status_code == 200 and body["selected"] == ["investigacoes", "grafo"] and not body["keep_mitre"]
        assert client.get("/api/cleanup/preview?categories=usuarios").status_code == 400
        for bad in ({"categories": ["investigacoes"]}, {"categories": ["investigacoes"], "confirm": "apagar"},
                    {"categories": ["investigacoes"], "confirm": "APAGAR "}):
            r = client.post("/api/cleanup/run", json=bad)
            assert r.status_code == 400 and "APAGAR" in r.json()["detail"]
        assert counts(["investigations"]) == {"investigations": 2}
        assert client.post("/api/cleanup/run", json={"categories": [], "confirm": "APAGAR"}).status_code == 400
        r = client.post("/api/cleanup/run", json={"categories": ["investigacoes", "social"], "confirm": "APAGAR"})
        assert r.status_code == 200, r.text
        out = r.json()
        assert out["deleted"] == {"investigacoes": 2, "social": 2} and out["total"] == 4
        assert out["backup"] and Path(out["backup"]).is_file() and out["backup_name"].startswith("cti-backup-")
        assert client.get("/api/stats").json()["total"] == 0
        audit = auth.list_audit(10)
        assert any(a["event"] == "limpeza_pesquisas" and a["outcome"] == "success" and a["username"] == "admin.teste" for a in audit)
        assert any(a["event"] == "limpeza_pesquisas" and a["outcome"] == "refused" for a in audit)


def test_api_409_when_job_running(monkeypatch):
    seed(1)
    monkeypatch.setattr(cleanup, "running_jobs", lambda conn=None, stale_hours=None: ["varredura ativa (simulada)"])
    with TestClient(app) as client:
        r = client.post("/api/cleanup/run", json={"categories": ["investigacoes"], "confirm": "APAGAR"})
        assert r.status_code == 409 and "em andamento" in r.json()["detail"]
        assert client.get("/api/cleanup/preview").json()["running_jobs"] == ["varredura ativa (simulada)"]
    assert counts(["investigations"]) == {"investigations": 1}


def test_api_admin_only_and_csrf(monkeypatch):
    seed(1)
    monkeypatch.setenv("CTI_TEST_AUTO_LOGIN", "0")
    auth.create_user(ANALYST, ANALYST_PW, "analista")
    with TestClient(app) as client:
        r = client.post("/api/auth/login", json={"username": ANALYST, "password": ANALYST_PW})
        tok = r.json()["csrf_token"]
        assert client.get("/api/cleanup/preview").status_code == 403
        r = client.post("/api/cleanup/run", json={"confirm": "APAGAR"}, headers={"X-CSRF-Token": tok})
        assert r.status_code == 403 and r.json()["code"] == "forbidden"
    with TestClient(app) as admin:
        r = admin.post("/api/auth/login", json={"username": "admin.teste", "password": "Senha-de-teste-2026!"})
        tok = r.json()["csrf_token"]
        r = admin.post("/api/cleanup/run", json={"categories": ["investigacoes"], "confirm": "APAGAR"})
        assert r.status_code == 403 and r.json()["code"] == "csrf"
        r = admin.post("/api/cleanup/run", json={"categories": ["investigacoes"], "confirm": "APAGAR"}, headers={"X-CSRF-Token": "errado"})
        assert r.status_code == 403
        assert counts(["investigations"]) == {"investigations": 1}
        r = admin.post("/api/cleanup/run", json={"categories": ["investigacoes"], "confirm": "APAGAR"}, headers={"X-CSRF-Token": tok})
        assert r.status_code == 200 and r.json()["total"] == 1
    with TestClient(app) as anon:
        assert anon.get("/api/cleanup/preview").status_code == 401


# ----------------------------------------------------------------------------- Elasticsearch/OpenSearch (SIMULADO)
@pytest.mark.parametrize("flavor", ["elasticsearch", "opensearch"])
def test_cluster_path_delete_by_query_and_outbox(flavor, monkeypatch):
    from tests import fake_es
    from cti.storage import elasticsearch as es
    monkeypatch.setenv("CTI_STORAGE_BACKEND", flavor)
    monkeypatch.setenv("CTI_ES_ALLOW_HTTP", "false")
    cluster = fake_es.install(monkeypatch, flavor=flavor)
    es.reset_runtime()
    es.init()
    seed(3)
    es.flush()
    assert cluster.count_table("investigations") == 3 and cluster.count_table("news_articles") == 3
    assert cluster.count_table("kb_objects") == 7
    p = cleanup.preview(["investigacoes", "noticias"])
    assert p["storage"]["reachable"] and p["storage"]["indices"]["cti-investigations"] == 3
    res = cleanup.run(["investigacoes", "noticias", "postura", "grafo"], keep_mitre=True)
    st = res["storage"]
    assert st["reachable"] and not st["errors"], st
    assert st["indices"]["cti-investigations"] == 3 and st["indices"]["cti-news"] == 3 and st["indices"]["cti-posture-findings"] == 3
    assert any(r["path"].endswith("/_delete_by_query") for r in cluster.requests)
    assert st["queued"] > 0 and st["pending"] == 0  # grafo parcial: exclusões pelo outbox, já enviadas
    assert st["indices"]["cti-kb-objects"] == 3 and st["indices"]["cti-kb-relationships"] == 2 and st["indices"]["cti-kb-inferences"] == 1
    for t in ("investigations", "news_articles", "posture_scans", "posture_findings", "posture_assets"):
        assert cluster.count_table(t) == 0, t
    assert cluster.count_table("kb_objects") == 4 and cluster.count_table("kb_relationships") == 1
    assert cluster.count_table("social_items") == 3 and cluster.count_table("yara_rules") == 1
    with connection() as conn:
        assert conn.execute("SELECT COUNT(*) FROM storage_outbox").fetchone()[0] == 0


def test_cluster_down_keeps_deletions_in_outbox(monkeypatch):
    from tests import fake_es
    from cti.storage import elasticsearch as es
    monkeypatch.setenv("CTI_STORAGE_BACKEND", "elasticsearch")
    monkeypatch.setenv("CTI_ES_ALLOW_HTTP", "false")
    cluster = fake_es.install(monkeypatch)
    es.reset_runtime()
    es.init()
    seed(2)
    es.flush()
    cluster.down = True
    res = cleanup.run(["investigacoes"])
    assert not res["storage"]["reachable"] and res["storage"]["pending"] >= 2 and counts(["investigations"]) == {"investigations": 0}
    cluster.down = False
    es.reset_runtime_backoff()
    es.flush()
    assert cluster.count_table("investigations") == 0


# ----------------------------------------------------------------------------- CLI
def _cli(monkeypatch, capsys, *argv, stdin=""):
    from cti import cli
    monkeypatch.setattr(sys, "argv", ["cti", "cleanup", *argv])
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
    monkeypatch.setattr("builtins.input", lambda prompt="": (print(prompt, end=""), sys.stdin.readline().rstrip("\n"))[1])
    code = cli.main()
    return code, capsys.readouterr().out


def test_cli_simulate_and_confirm(monkeypatch, capsys):
    seed(2)
    code, out = _cli(monkeypatch, capsys, "--simular", "--incluir-grafo", "--sem-cofre")
    assert code == 0 and "Simulação: nada foi apagado." in out and "Investigações de IOC e histórico" in out
    assert "Referência MITRE ATT&CK mantida" in out and "TAXII" in out
    assert counts(["investigations"]) == {"investigations": 2}
    code, out = _cli(monkeypatch, capsys, "--sem-cofre", stdin="apagar\n")
    assert code == 1 and "Digite APAGAR para confirmar" in out and "Cancelado" in out
    assert counts(["investigations"]) == {"investigations": 2}
    code, out = _cli(monkeypatch, capsys, "--incluir-takedown", "--sem-cofre", stdin="APAGAR\n")
    assert code == 0 and "Backup salvo em:" in out and "Pronto:" in out
    assert counts(["investigations", "td_cases", "push_queue", "kb_objects"]) == {"investigations": 0, "td_cases": 0, "push_queue": 2, "kb_objects": 7}
    code, out = _cli(monkeypatch, capsys, "--incluir-grafo", "--sem-mitre", "--sim", "--sem-backup", "--sem-cofre")
    assert code == 0 and "Backup salvo" not in out and counts(["kb_objects"]) == {"kb_objects": 0}
    code, out = _cli(monkeypatch, capsys, "--simular", "--json", "--sem-cofre")
    assert code == 0 and json.loads(out)["total"] == 0


def test_cli_is_registered_and_script_not_packaged():
    from cti import cli
    src = (ROOT / "cti" / "cli.py").read_text(encoding="utf-8")
    for opt in ("--simular", "--incluir-grafo", "--incluir-takedown", "--incluir-fila", "--manter-mitre", "--sem-mitre", "--sem-backup", "--sim"):
        assert f'"{opt}"' in src
    assert not (ROOT / "limpar_pesquisas.py").exists() and not (ROOT / "cti" / "limpar_pesquisas.py").exists()
    assert cli.main


def test_dashboard_has_cleanup_card_contract():
    html = (ROOT / "docs" / f"CTI_v{__import__('cti').__version__}_Dashboard_Completo.html").read_text(encoding="utf-8")
    for needle in ('id="clnCard"', "🧹 Limpar pesquisas", 'id="clnSimulate"', 'id="clnRun"', 'id="clnDialog"', 'id="clnConfirm"',
                   'id="clnKeepMitre"', "/api/cleanup/preview", "/api/cleanup/run", "confirm:", 'id="historyClean"',
                   "Mantidos: usuários, cofre e chaves, configurações, nomes monitorados, feeds, alvos e escopo autorizado, modelos de takedown, regras YARA, TAXII"):
        assert needle in html, needle
    card = html[html.index('id="clnCard"') - 80:html.index('id="clnCard"')]
    assert "data-admin-only" in card
