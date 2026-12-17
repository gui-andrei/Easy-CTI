"""Backend Elasticsearch 8.x / OpenSearch 2.x (v2.4.0) — TESTES DE CONTRATO SIMULADOS.

Todos usam o cluster FALSO em memória de ``tests/fake_es.py``: nenhum Elasticsearch/OpenSearch real é contatado.
Cobrem modelos/mapeamentos/ILM/ISM/aliases, outbox (index/delete, refresh=wait_for, versão externa, ids idempotentes),
migração (dry-run, contagens, verificação, idempotência, retomada, sem perda, nunca apaga o SQLite, retenção),
search_after, agregações, busca global e do grafo, troca de backend, credenciais (cofre, redação), TLS, erros
(401/403/429/5xx/cluster vermelho) com mensagens em pt-BR e as rotas da API usadas pelos botões do dashboard."""
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cti import db, vault
from cti.storage import es_client, es_indices as ix, elasticsearch as es
from tests import fake_es

ROOT = Path(__file__).resolve().parents[1]
DASHBOARD = ROOT / "docs" / "CTI_v2.4.2_Dashboard_Completo.html"
API_KEY_PLAIN = "kid-simulado:SEGREDO-API-KEY-SIMULADA-123"
VAULT_PW = "senha-do-cofre-de-teste-2026"


@pytest.fixture
def cluster(monkeypatch):
    monkeypatch.setenv("CTI_STORAGE_BACKEND", "elasticsearch")
    c = fake_es.install(monkeypatch)
    es.reset_runtime()
    yield c
    es.reset_runtime()


def _init(c=None):
    return es.init()


def _docs(cluster, table):
    return [(n, d, v, s) for n in list(cluster.indices) for (_, d, v, s) in cluster.all_docs(n, include_pending=True) if s.get("table") == table]


# ----------------------------------------------------------------------------- inicialização
def test_init_creates_policies_templates_explicit_mappings_and_aliases(cluster):
    rep = _init()
    assert {p["name"] for p in rep["policies"]} == {"cti-raw-policy", "cti-news-policy"}
    pol = cluster.policies["cti-news-policy"]["policy"]["phases"]
    assert "rollover" in pol["hot"]["actions"] and pol["delete"]["min_age"] == "365d" and "delete" in pol["delete"]["actions"]
    assert cluster.policies["cti-raw-policy"]["policy"]["phases"]["delete"]["min_age"] == "90d"
    tpl = cluster.templates["cti-kb-objects-template"]
    m = tpl["template"]["mappings"]
    assert m["dynamic"] is False, "mapeamento explícito (sem campos dinâmicos)"
    props = m["properties"]
    assert props["type"]["type"] == "keyword" and props["description"]["type"] == "text" and props["value_ip"]["type"] == "ip"
    assert props["external_references"]["type"] == "nested" and props["data"]["enabled"] is False
    assert props["created"]["type"] == "date"
    assert cluster.templates["cti-active-findings-template"]["template"]["mappings"]["properties"]["ip"]["type"] == "ip"
    assert cluster.templates["cti-active-assets-template"]["template"]["mappings"]["properties"]["ports"]["type"] == "nested"
    news = cluster.templates["cti-news-template"]["template"]["settings"]
    assert news["index.lifecycle.name"] == "cti-news-policy" and news["index.lifecycle.rollover_alias"] == "cti-news-write"
    assert cluster.templates["cti-news-template"]["index_patterns"] == ["cti-news-0*"]
    # aliases de leitura e escrita (escrita marcada como is_write_index → reindexação/rollover seguros)
    assert cluster.aliases["cti-kb-objects-write"] == {"cti-kb-objects-v1": {"is_write_index": True}}
    assert "cti-kb-objects-v1" in cluster.aliases["cti-kb-objects"]
    assert cluster.aliases["cti-news-write"] == {"cti-news-000001": {"is_write_index": True}}
    assert "cti-audit-v1" not in cluster.indices, "espelho da auditoria desligado por padrão"
    again = _init()
    assert again["created"] == [] and len(again["existing"]) == len(rep["created"]), "idempotente"


def test_opensearch_uses_ism_and_audit_mirror_flag(monkeypatch):
    monkeypatch.setenv("CTI_STORAGE_BACKEND", "opensearch")
    monkeypatch.setenv("CTI_ES_AUDIT_MIRROR", "true")
    cluster = fake_es.install(monkeypatch, flavor="opensearch")
    es.reset_runtime()
    rep = es.init()
    assert rep["cluster"]["distribution"] == "opensearch"
    pol = cluster.policies["cti-news-policy"]["policy"]
    assert pol["default_state"] == "hot" and pol["ism_template"][0]["index_patterns"] == ["cti-news-0*", "cti-social-0*", "cti-underground-0*"]
    assert cluster.templates["cti-news-template"]["template"]["settings"]["plugins.index_state_management.rollover_alias"] == "cti-news-write"
    assert "cti-audit-v1" in cluster.indices
    es.init()  # atualização de política ISM existente usa if_seq_no/if_primary_term
    puts = [r for r in cluster.requests if r["path"] == "/_plugins/_ism/policies/cti-news-policy" and r["method"] == "PUT"]
    assert puts[-1]["params"].get("if_seq_no") == 1
    # auditoria espelhada é somente-inclusão (op create)
    from cti import auth
    auth.create_user("auditado.teste", "Senha-muito-boa-2026!", "analista")
    ops = [list(x)[0] for r in cluster.requests if r["ndjson"] for x in r["ndjson"][::1] if isinstance(x, dict) and len(x) == 1 and
           list(x)[0] in ("create", "index", "delete") and x[list(x)[0]].get("_index", "").startswith("cti-audit")]
    assert ops and set(ops) == {"create"}


# ----------------------------------------------------------------------------- outbox (sincronização)
def test_outbox_sync_uses_wait_for_external_version_and_idempotent_ids(cluster):
    _init()
    iid = db.save_investigation("203.0.113.7", "ipv4", 40, "médio", "resumo exemplo", {"otx": {"status": "ok", "data": {}}})
    docs = _docs(cluster, "investigations")
    assert len(docs) == 1 and docs[0][1] == str(iid) and docs[0][3]["indicator_ip"] == "203.0.113.7"
    bulk = [r for r in cluster.requests if r["path"] == "/_bulk"]
    assert bulk and bulk[-1]["params"].get("refresh") == "wait_for", "a tela lê logo após gravar"
    meta = bulk[-1]["ndjson"][0]["index"]
    assert meta["version_type"] == "external_gte" and meta["version"] >= 2 and meta["_index"] == "cti-investigations-write"
    with db.connection() as c:
        c.execute("UPDATE investigations SET verdict='alto' WHERE id=?", (iid,))
    docs = _docs(cluster, "investigations")
    assert len(docs) == 1 and docs[0][3]["verdict"] == "alto", "mesmo _id: atualização sem duplicar"
    with db.connection() as c:
        c.execute("DELETE FROM investigations WHERE id=?", (iid,))
    assert _docs(cluster, "investigations") == []
    with db.connection() as c:
        assert es.pending(c) == 0


def test_same_stix_object_twice_is_one_document_with_stix_id(cluster):
    _init()
    from cti.knowledge.store import kb
    with kb() as s:
        a = s.observable("domain", "malicioso.example.com", origin="teste")
    with kb() as s:
        b = s.observable("domain", "malicioso.example.com", origin="teste")
    assert a == b
    docs = [d for d in _docs(cluster, "kb_objects") if d[1] == a]
    assert len(docs) == 1 and docs[0][1].startswith("domain-name--")


def test_cluster_down_keeps_queue_without_breaking_local_write_then_resumes(cluster):
    _init()
    cluster.down = True
    iid = db.save_investigation("198.51.100.9", "ipv4", 5, "baixo", "x", {})
    assert db.get_investigation(iid)["indicator"] == "198.51.100.9", "a escrita local nunca falha por causa do cluster"
    with db.connection() as c:
        assert es.pending(c) == 1
    st = es.status(probe=True)
    assert st["reachable"] is False and "inacessível" in st["error"]["message"] and st["local"]["pending"] == 1
    assert es._state["last_error"]["code"] == "es_unavailable"
    cluster.down = False
    es.reset_runtime_backoff()
    out = es.flush()
    assert out["sent"] == 1 and out["pending"] == 0 and len(_docs(cluster, "investigations")) == 1


def test_dead_letter_and_retry_items(cluster):
    _init()
    cluster.reject_ids.add("1")
    db.save_investigation("192.0.2.1", "ipv4", 5, "baixo", "x", {})
    with db.connection() as c:
        assert es.pending(c) == 0
        dl = c.execute("SELECT tbl, key, error FROM storage_deadletter").fetchall()
    assert dl and dl[0][0] == "investigations" and "mapper_parsing_exception" in dl[0][2]
    cluster.throttle_ids.add("2")
    db.save_investigation("192.0.2.2", "ipv4", 5, "baixo", "x", {})
    with db.connection() as c:
        assert es.pending(c) == 1, "429 no item: continua na fila para nova tentativa"
    cluster.throttle_ids.clear()
    es.flush()
    assert {d[1] for d in _docs(cluster, "investigations")} == {"2"}
    cluster.reject_ids.clear()
    with db.connection() as c:
        c.execute("DELETE FROM storage_deadletter")


def test_uninitialized_cluster_is_never_written_and_keeps_queue(cluster):
    db.save_investigation("192.0.2.3", "ipv4", 5, "baixo", "x", {})
    assert not cluster.indices, "sem storage-init o CTI não deixa o cluster criar índices dinâmicos"
    assert "não inicializados" in es._state["last_error"]["message"]
    es.reset_runtime_backoff()
    _init()
    es.flush()
    assert len(_docs(cluster, "investigations")) == 1


def test_rollover_generation_is_updated_in_place(cluster, monkeypatch):
    _init()
    from cti import news
    now = datetime.now(timezone.utc).isoformat()
    with db.connection() as c:
        c.executescript(news.SCHEMA)
        c.execute("INSERT INTO news_articles(id,term,first_seen,published,severity,data_json) VALUES ('n1','exemplo-marca',?,?,'baixo',?)",
                  (now, now, json.dumps({"title": "Exemplo marca em notícia", "summary": "texto"})))
    # rollover simulado: nova geração passa a ser a de escrita
    cluster._create_index("cti-news-000002")
    cluster.aliases["cti-news-write"] = {"cti-news-000001": {}, "cti-news-000002": {"is_write_index": True}}
    with db.connection() as c:
        c.execute("UPDATE news_articles SET severity='alto' WHERE id='n1'")
    docs = _docs(cluster, "news_articles")
    assert len(docs) == 1 and docs[0][0] == "cti-news-000001" and docs[0][3]["severity"] == "alto", "sem duplicar entre gerações"


def test_raw_evidence_is_trimmed_into_its_own_retention_index(cluster, monkeypatch):
    monkeypatch.setenv("CTI_ES_EVIDENCE_MAX_CHARS", "600")
    _init()
    from cti import active_findings as af
    f = af._finding("exemplo-marca.com", "www.exemplo-marca.com", 443, "exposicao", "t1", "Painel exposto", "nuclei",
                    ip="203.0.113.10", raw="X" * 5000)
    af.prioritize(f)
    af.persist("run-1", "exemplo-marca.com", [f], {"nuclei"})
    raw = _docs(cluster, "raw-evidence")
    assert len(raw) == 1 and raw[0][0].startswith("cti-raw-evidence-0") and raw[0][3]["trimmed"] is True
    assert len(raw[0][3]["evidence_text"]) == 600
    main = _docs(cluster, "active_findings")[0][3]
    assert "raw" not in json.dumps(main.get("data", {})), "evidência bruta fora do índice principal"


# ----------------------------------------------------------------------------- migração
def _seed_legacy(n=7):
    """Banco com dados ANTES do backend de cluster (sem gatilhos)."""
    import os
    os.environ["CTI_STORAGE_BACKEND"] = "sqlite"
    for i in range(n):
        db.save_investigation(f"192.0.2.{i + 10}", "ipv4", i, "baixo", f"inv {i}", {})
    from cti import news
    old = (datetime.now(timezone.utc) - timedelta(days=400)).isoformat()
    with db.connection() as c:
        c.executescript(news.SCHEMA)
        c.execute("INSERT INTO news_articles(id,term,first_seen,published,severity,data_json) VALUES ('velha','exemplo-marca',?,?,'baixo','{}')", (old, old))
        c.execute("INSERT INTO news_articles(id,term,first_seen,published,severity,data_json) VALUES ('nova','exemplo-marca',?,?,'baixo','{}')",
                  (datetime.now(timezone.utc).isoformat(), None))
    os.environ["CTI_STORAGE_BACKEND"] = "elasticsearch"


def test_migration_dry_run_then_run_counts_verification_idempotent_and_no_loss(cluster):
    _seed_legacy()
    plan = es.migrate(dry_run=True)
    inv = next(t for t in plan["tables"] if t["table"] == "investigations")
    assert plan["dry_run"] and inv["rows"] == 7 and inv["pending"] == 7
    assert next(t for t in plan["tables"] if t["table"] == "news_articles")["outside_retention"] == 1
    assert not any(r["path"] == "/_bulk" for r in cluster.requests), "dry-run não envia nada"
    res = es.migrate(batch=3)
    assert res["ok"], res["verification"]
    t = next(x for x in res["tables"] if x["table"] == "investigations")
    assert t["indexed"] == 7 and t["errors"] == 0
    assert next(x for x in res["tables"] if x["table"] == "news_articles")["skipped"] == 1, "fora da retenção do ILM"
    v = next(x for x in res["verification"] if x["table"] == "investigations")
    assert v["expected"] == v["documents"] == 7 and v["sampled"] >= 2 and v["mismatches"] == []
    assert len(_docs(cluster, "investigations")) == 7
    again = es.migrate(batch=3)
    assert again["ok"] and next(x for x in again["tables"] if x["table"] == "investigations")["indexed"] == 7, "ponto de controle: nada novo"
    full = es.migrate(batch=3, reset=True)
    assert full["ok"] and len(_docs(cluster, "investigations")) == 7, "reenvio completo sem duplicar"
    with db.connection() as c:
        assert c.execute("SELECT COUNT(*) FROM investigations").fetchone()[0] == 7, "nunca apaga o SQLite"
    bulk = [r for r in cluster.requests if r["path"] == "/_bulk"]
    assert all(m.get("version") == es.MIGRATION_VERSION for r in bulk for m in (x.get("index") for x in r["ndjson"]) if m)


def test_migration_resumes_after_failure_without_loss(cluster):
    _seed_legacy(9)
    _init()
    calls = {"n": 0}
    orig = es.send

    def flaky(c, actions, refresh):
        if refresh is None:  # só os lotes da migração (o outbox usa refresh=wait_for)
            calls["n"] += 1
        if refresh is None and calls["n"] == 2:
            raise es_client.StorageServerError("Erro interno do Elasticsearch (HTTP 503).")
        return orig(c, actions, refresh)
    es.send = flaky
    try:
        with pytest.raises(es_client.StorageError):
            es.migrate(batch=4, only=["investigations"])
    finally:
        es.send = orig
    with db.connection() as c:
        row = c.execute("SELECT last_rowid, indexed FROM storage_migration WHERE tbl='investigations'").fetchone()
    assert row[0] == 4 and row[1] == 4, "ponto de controle salvo depois do 1º lote"
    assert es.migration_progress().get("error")
    res = es.migrate(batch=4, only=["investigations"])
    assert res["ok"] and len(_docs(cluster, "investigations")) == 9


def test_stale_migration_never_overwrites_newer_outbox_version(cluster):
    _seed_legacy(1)
    _init()
    with db.connection() as c:  # alteração depois do gatilho ligado → versão do outbox (≥ 2)
        c.execute("UPDATE investigations SET verdict='alto'")
    doc = _docs(cluster, "investigations")[0]
    assert doc[2] >= 2
    # migração (versão 1) com conteúdo antigo: o cluster recusa com 409 e o documento mais novo permanece
    spec = ix.SPECS["investigations"]
    row = {"id": 1, "created_at": "2026-01-01T00:00:00+00:00", "indicator": "192.0.2.10", "indicator_type": "ipv4", "score": 0,
           "verdict": "baixo", "summary": "antigo", "evidence_json": "{}"}
    _, did, d = ix.build_docs(spec, row, [1], es._now(), 8000)[0]
    res = es.send(es.client(), [({"index": {"_index": "cti-investigations-write", "_id": did, "version": 1, "version_type": "external_gte"}}, d)], None)
    assert res[0][0] == "newer"
    assert _docs(cluster, "investigations")[0][3]["verdict"] == "alto"


# ----------------------------------------------------------------------------- leitura: search_after, agregações, buscas
def test_browse_search_after_pages_without_duplicates(cluster):
    _init()
    for i in range(7):
        db.save_investigation(f"192.0.2.{50 + i}", "ipv4", i, "baixo", f"inv {i}", {})
    seen, after = [], None
    while True:
        page = es.browse("investigations", size=3, after=after)
        seen += [d["doc_id"] for d in page["items"]]
        after = page["next_after"]
        if not after:
            break
    assert len(seen) == 7 and len(set(seen)) == 7
    assert any("search_after" in (r["body"] or {}) for r in cluster.requests if r["path"].endswith("/_search"))


def test_kpis_aggregations(cluster):
    _init()
    db.save_investigation("192.0.2.60", "ipv4", 80, "alto", "x", {})
    db.save_investigation("192.0.2.61", "ipv4", 10, "baixo", "x", {})
    from cti import active_findings as af
    f = af._finding("exemplo-marca.com", "vpn.exemplo-marca.com", 443, "vulnerabilidade", "CVE-2024-0001", "CVE-2024-0001", "nuclei",
                    cve="CVE-2024-0001", ip="203.0.113.20")
    f.update(kev=True, ransomware=False, exploit_public=True)
    af.prioritize(f)
    af.persist("run-k", "exemplo-marca.com", [f], {"nuclei"})
    k = es.kpis()
    assert k["by_table"]["investigations"] == 2 and k["investigations_verdict"] == {"alto": 1, "baixo": 1}
    assert k["findings"]["kev"] == 1 and k["findings"]["exploit_public"] == 1 and k["findings"]["severity"]["crítico"] == 1
    body = next(r["body"] for r in reversed(cluster.requests) if r["path"].endswith("/_search"))
    assert body["size"] == 0 and "aggs" in body


def test_global_search_full_text_exact_ioc_facets_and_highlight(cluster):
    _init()
    from cti import news
    now = datetime.now(timezone.utc).isoformat()
    with db.connection() as c:
        c.executescript(news.SCHEMA)
        c.execute("INSERT INTO news_articles(id,term,first_seen,published,severity,data_json) VALUES ('n9','exemplo-marca',?,?,'alto',?)",
                  (now, now, json.dumps({"title": "Vazamento atribuído ao grupo Exemplo", "summary": "Empresa Exemplo Ltda confirma incidente"})))
    sha = "a" * 64
    db.save_investigation(sha, "sha256", 90, "alto", "hash exemplo", {})
    r = es.global_search("empresa exemplo")
    assert r["total"] >= 1 and r["items"][0]["table"] == "news_articles" and r["items"][0]["area"] == "brand"
    assert "\u00ab" in r["items"][0]["snippet"] and r["facets"]["news_articles"] == 1
    r2 = es.global_search(sha)
    assert any(i["table"] == "investigations" for i in r2["items"])
    with pytest.raises(ValueError):
        es.global_search("a")


def test_graph_search_goes_to_cluster(cluster):
    _init()
    from cti.knowledge import graph
    from cti.knowledge.store import kb
    with kb() as s:
        oid = s.named("malware", "MalwareExemplo", origin="teste", created_by=None, confidence=60)
    out = graph.search("malwareexemplo")
    assert out["items"] and out["items"][0]["id"] == oid
    assert any(r["path"] == "/cti-kb-objects/_search" for r in cluster.requests), "LIKE substituído por consulta no índice"
    cluster.down = True  # cluster fora: volta ao SQLite
    assert graph.search("malwareexemplo")["items"][0]["id"] == oid
    cluster.down = False


# ----------------------------------------------------------------------------- troca de backend
def test_backend_switching_wires_and_unwires_triggers(cluster, monkeypatch):
    _init()
    db.save_investigation("192.0.2.70", "ipv4", 1, "baixo", "x", {})
    with db.connection() as c:
        assert c.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name LIKE 'cti_sync_%'").fetchone()[0] > 0
    monkeypatch.setenv("CTI_STORAGE_BACKEND", "sqlite")
    db._UNWIRED.clear()
    db.save_investigation("192.0.2.71", "ipv4", 1, "baixo", "x", {})
    with db.connection() as c:
        assert c.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name LIKE 'cti_sync_%'").fetchone()[0] == 0
        assert c.execute("SELECT value FROM storage_state WHERE key='unwired_at'").fetchone()
    monkeypatch.setenv("CTI_STORAGE_BACKEND", "elasticsearch")
    st = es.status(probe=False)
    assert st["migration_recommended"] is True, "período no SQLite: recomenda storage-migrate"
    assert len(_docs(cluster, "investigations")) == 1


# ----------------------------------------------------------------------------- segurança: credenciais, TLS, URL, erros
def _vault_with(name, value):
    vault.initialize(VAULT_PW)
    token = vault.login(VAULT_PW)
    vault.set_secret(token, name, value)
    return token


def test_api_key_from_vault_and_redaction(cluster):
    cluster.require_auth = True
    import base64
    cluster.api_key = base64.b64encode(API_KEY_PLAIN.encode()).decode()
    with pytest.raises(es_client.StorageAuthError) as ei:
        es.test_connection()
    assert "401" in str(ei.value) and "cofre" in str(ei.value)
    _vault_with("ELASTICSEARCH_API_KEY", API_KEY_PLAIN)
    assert es.test_connection()["ok"] is True
    assert cluster.requests[-1]["auth"].startswith("ApiKey ")
    assert es_client.credentials_state()["method"] == "api_key"
    text = f"Authorization: ApiKey {cluster.api_key} falhou para https://cti:{API_KEY_PLAIN}@127.0.0.1:9200 {API_KEY_PLAIN}"
    red = es_client.redact(text)
    assert cluster.api_key not in red and "SEGREDO-API-KEY-SIMULADA-123" not in red and "***" in red
    st = json.dumps(es.status(probe=True))
    assert "SEGREDO" not in st and cluster.api_key not in st


def test_basic_credentials_from_vault(cluster):
    cluster.require_auth = True
    cluster.basic = "cti_writer:Senha-Do-Cluster-2026"
    _vault_with("ELASTICSEARCH_CREDENTIALS", "cti_writer:Senha-Do-Cluster-2026")
    assert es.test_connection()["ok"] and cluster.requests[-1]["auth"].startswith("Basic ")


def test_tls_on_by_default_explicit_off_flag_warns_and_tls_errors(cluster, monkeypatch, tmp_path):
    es.test_connection()
    assert cluster.requests[-1]["verify"] is True and es_client.tls_warning() is None
    ca = tmp_path / "ca.crt"
    ca.write_text("simulado")
    monkeypatch.setenv("CTI_ES_CA_CERT", str(ca))
    es.test_connection()
    assert cluster.requests[-1]["verify"] == str(ca)
    monkeypatch.setenv("CTI_ES_VERIFY_TLS", "false")
    out = es.test_connection()
    assert cluster.requests[-1]["verify"] is False and "DESLIGADA" in out["tls_warning"]
    assert "DESLIGADA" in es.status(probe=False)["tls_warning"]
    monkeypatch.setenv("CTI_ES_VERIFY_TLS", "true")
    cluster.tls_error = True
    with pytest.raises(es_client.StorageTLSError, match="CTI_ES_CA_CERT"):
        es.test_connection()


@pytest.mark.parametrize("url,ok", [("https://127.0.0.1:9200", True), ("https://10.0.0.5:9200", True), ("https://localhost:9200", True),
                                    ("https://user:pw@127.0.0.1:9200", False), ("https://127.0.0.1:9200/?x=1", False),
                                    ("http://127.0.0.1:9200", False), ("https://203.0.113.50:9200", False), ("ftp://127.0.0.1", False),
                                    ("https://127.0.0.1:9200/caminho", False)])
def test_url_validation_no_ssrf(url, ok):
    cfg = {**es_client.config(), "url": url}
    if ok:
        assert es_client.validate_url(url, cfg).startswith("https://")
    else:
        with pytest.raises(es_client.StorageConfigError):
            es_client.validate_url(url, cfg)


def test_http_only_with_flag_and_loopback(monkeypatch):
    cfg = {**es_client.config(), "allow_http": True}
    assert es_client.validate_url("http://127.0.0.1:9200", cfg) == "http://127.0.0.1:9200"
    with pytest.raises(es_client.StorageConfigError, match="loopback"):
        es_client.validate_url("http://10.0.0.5:9200", cfg)
    monkeypatch.setenv("CTI_ES_ALLOW_HTTP", "true")
    monkeypatch.setenv("CTI_ES_URL", "http://127.0.0.1:9200")
    assert "SEM TLS" in es_client.tls_warning()
    assert es_client.validate_url("https://203.0.113.50:9200", {**cfg, "allow_remote_url": True})


@pytest.mark.parametrize("status,exc,text", [(403, es_client.StorageForbidden, "Permissão insuficiente"),
                                             (429, es_client.StorageRateLimited, "sobrecarregado"),
                                             (500, es_client.StorageServerError, "Erro interno"),
                                             (503, es_client.StorageServerError, "Erro interno")])
def test_http_errors_have_ptbr_messages(cluster, status, exc, text):
    for _ in range(4):
        cluster.fail_queue.append((status, {"error": {"type": "simulado", "reason": "falha simulada"}, "status": status}))
    with pytest.raises(exc, match=text):
        es.test_connection()
    cluster.fail_queue.clear()


def test_retry_on_429_then_success(cluster):
    cluster.fail_queue.append((429, {"error": "too many"}))
    assert es.test_connection()["ok"]


def test_cluster_red_refuses_init_and_warns(cluster):
    cluster.health = "red"
    out = es.test_connection()
    assert out["ok"] is False and "VERMELHO" in out["message"]
    with pytest.raises(es_client.StorageClusterRed, match="VERMELHO"):
        es.init()
    cluster.health = "yellow"
    assert "AMARELO" in es.test_connection()["message"]


# ----------------------------------------------------------------------------- API e dashboard
def test_api_storage_routes_and_admin_only(cluster):
    with TestClient(app_()) as client:
        st = client.get("/api/storage/status").json()
        assert st["backend"] == "elasticsearch" and st["search_enabled"] is True and st["reachable"] is True
        assert client.post("/api/storage/test").json()["ok"] is True
        init = client.post("/api/storage/init").json()
        assert "cti-kb-objects-v1" in init["created"]
        dry = client.post("/api/storage/migrate", json={"dry_run": True}).json()
        assert dry["dry_run"] is True and dry["tables"]
        assert client.post("/api/storage/migrate", json={"dry_run": False}).status_code == 409, "exige confirmação"
        run = client.post("/api/storage/migrate", json={"dry_run": False, "confirm": True}).json()
        assert run["started"] is True
        import time
        for _ in range(100):
            prog = client.get("/api/storage/migrate/status").json()["progress"]
            if not prog.get("running"):
                break
            time.sleep(0.05)
        assert prog["result"]["ok"] is True
        assert client.post("/api/storage/flush").json()["pending"] == 0
        assert client.get("/api/storage/kpis").status_code == 200
        db.save_investigation("192.0.2.99", "ipv4", 70, "alto", "teste de busca global", {})
        res = client.get("/api/search", params={"q": "192.0.2.99"}).json()
        assert res["items"] and res["items"][0]["table"] == "investigations"
        assert client.get("/api/storage/browse", params={"type": "investigations", "size": 5}).status_code == 200
        assert client.get("/api/storage/browse", params={"type": "inexistente"}).status_code == 422
        audit = client.get("/api/active/audit").json()
        items = audit if isinstance(audit, list) else (audit.get("events") or [])
        assert any("banco de dados" in (a.get("action") or "") for a in items)
    from cti import auth
    auth.create_user("analista.teste", "Senha-de-analista-2026!", "analista")
    with TestClient(app_()) as an:
        an._cti_login_done = True
        r = an.post("/api/auth/login", json={"username": "analista.teste", "password": "Senha-de-analista-2026!"})
        an._cti_csrf = r.json()["csrf_token"]
        assert an.get("/api/storage/status").status_code == 200
        for path in ("/api/storage/test", "/api/storage/init", "/api/storage/migrate", "/api/storage/flush"):
            assert an.post(path, json={"dry_run": True}).status_code == 403, path


def test_api_storage_in_sqlite_mode(monkeypatch):
    monkeypatch.setenv("CTI_STORAGE_BACKEND", "sqlite")
    cluster = fake_es.install(monkeypatch)
    es.reset_runtime()
    with TestClient(app_()) as client:
        st = client.get("/api/storage/status").json()
        assert st["backend"] == "sqlite" and st["search_enabled"] is False
        assert st["reachable"] is True, "dá para testar/preparar o cluster antes de trocar o backend"
        r = client.get("/api/search", params={"q": "teste"})
        assert r.status_code == 409 and "Elasticsearch" in r.json()["detail"]
        assert client.get("/api/storage/kpis").status_code == 409
        assert client.post("/api/storage/flush").status_code == 409
        assert client.post("/api/storage/init").status_code == 200 and cluster.indices
    with db.connection() as c:
        assert c.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name LIKE 'cti_sync_%'").fetchone()[0] == 0
    assert client.get("/health").json()["storage"] == "sqlite"


def test_api_storage_errors_are_mapped(cluster):
    cluster.down = True
    with TestClient(app_()) as client:
        st = client.get("/api/storage/status").json()
        assert st["reachable"] is False
        r = client.post("/api/storage/test")
        assert r.status_code == 502 and "inacessível" in r.json()["detail"]
        cluster.down = False
        cluster.health = "red"
        r = client.post("/api/storage/init")
        assert r.status_code == 503 and "VERMELHO" in r.json()["detail"]


def test_cli_storage_commands(cluster, capsys, monkeypatch):
    import sys
    from cti import cli
    for argv, code in ((["cti", "storage-init", "--sem-cofre"], 0), (["cti", "storage-status", "--sem-cofre"], 0),
                       (["cti", "storage-migrate", "--from", "sqlite", "--to", "elasticsearch", "--dry-run", "--sem-cofre"], 0),
                       (["cti", "storage-migrate", "--to", "elasticsearch", "--batch", "50", "--sem-cofre"], 0),
                       (["cti", "storage-flush", "--sem-cofre"], 0)):
        monkeypatch.setattr(sys, "argv", argv)
        assert cli.main() == code, argv
    out = capsys.readouterr().out
    assert "ENSAIO" in out and "Nenhum dado foi apagado do SQLite" in out and "Verificação" in out
    cluster.down = True
    monkeypatch.setattr(sys, "argv", ["cti", "storage-init", "--sem-cofre"])
    assert cli.main() == 6 and "inacessível" in capsys.readouterr().out


def test_dashboard_storage_buttons_map_to_real_routes():
    html = DASHBOARD.read_text(encoding="utf-8")
    m = re.search(r"const STORE=\{(.*?)\};", html, re.S)
    assert m, "tabela de rotas STORE no dashboard"
    routes = dict(re.findall(r"(\w+):'([A-Z]+ /api/[^']+)'", m.group(1)))
    api_src = (ROOT / "cti" / "api.py").read_text(encoding="utf-8")
    for key, spec in routes.items():
        method, path = spec.split(" ")
        pattern = re.escape(f'@app.{method.lower()}("{path}")').replace(re.escape("{id}"), r"\{\w+\}")
        assert re.search(pattern, api_src), f"{key}: {spec}"
    for btn in ("dbTest", "dbInit", "dbDryRun", "dbMigrate", "dbFlush", "dbReload", "gsInput", "gsGo"):
        assert f'id="{btn}"' in html, btn
    assert "Buscar em tudo" in html and "Banco de dados" in html


def app_():
    from cti.api import app
    return app
