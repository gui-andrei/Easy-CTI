import os

import pytest

# v2.3.0: a API exige login. Os testes de API fazem login real com este usuário administrador,
# criado no banco temporário de cada teste (veja ``auto_login``). Testes de autenticação desligam
# o login automático com CTI_TEST_AUTO_LOGIN=0 e conduzem o fluxo manualmente.
TEST_USER, TEST_PASSWORD = "admin.teste", "Senha-de-teste-2026!"


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("CTI_DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "false")
    monkeypatch.setenv("CTI_HOST", "127.0.0.1")
    monkeypatch.delenv("CTI_AUTH_ENABLED", raising=False)
    from cti import vault, ransomware_live
    vault._sessions.clear(); vault._runtime_key = None
    ransomware_live.reset_limits()
    yield
    vault._sessions.clear(); vault._runtime_key = None
    ransomware_live.reset_limits()


@pytest.fixture(autouse=True)
def storage_backend(isolated, monkeypatch):
    """v2.4.0: com CTI_TEST_STORAGE=elasticsearch|opensearch a suíte roda no backend de cluster contra o cluster FALSO
    em memória (tests/fake_es.py — SIMULADO). Ao fim de cada teste confere que nada se perdeu: fila do outbox vazia e,
    para cada tabela de inteligência, nº de linhas no SQLite == nº de documentos no cluster."""
    flavor = os.getenv("CTI_TEST_STORAGE", "").strip().lower()
    if flavor not in ("elasticsearch", "opensearch"):
        yield None
        return
    from tests import fake_es
    from cti.storage import elasticsearch as es, es_indices as ix
    monkeypatch.setenv("CTI_STORAGE_BACKEND", flavor)
    monkeypatch.setenv("CTI_ES_ALLOW_HTTP", "false")
    cluster = fake_es.install(monkeypatch, flavor=flavor)
    es.reset_runtime()
    es.init()
    yield cluster
    if os.getenv("CTI_STORAGE_BACKEND") != flavor or cluster is not fake_es.FakeES.cluster:
        return  # o teste trocou de backend/cluster de propósito
    cluster.health, cluster.down, cluster.tls_error, cluster.require_auth = "green", False, False, False
    cluster.fail_queue.clear(); cluster.forbid.clear(); cluster.reject_ids.clear(); cluster.throttle_ids.clear()
    es.reset_runtime()
    from cti.db import connection
    with connection() as conn:
        legacy = [k[7:] for (k,) in conn.execute("SELECT key FROM storage_state WHERE key LIKE 'legacy:%'")]
    if legacy:  # dados anteriores ao outbox (banco legado): é a migração que os leva ao cluster
        assert es.migrate(only=legacy)["ok"]
    es.flush()
    with connection() as conn:
        assert es.pending(conn) == 0, "fila do outbox não esvaziou"
        dead = conn.execute("SELECT COUNT(*) FROM storage_deadletter").fetchone()[0]
        counts = es.local_counts(conn)
    assert dead == 0, "documentos recusados pelo cluster (dead-letter)"
    for table, rows in counts.items():
        if ix.SPECS[table].audit:
            continue
        assert cluster.count_table(table) == rows, f"{table}: {rows} linha(s) no SQLite × {cluster.count_table(table)} documento(s) no cluster"


@pytest.fixture(autouse=True)
def auto_login(monkeypatch):
    """Todo TestClient faz login real em /api/auth/login antes da 1ª requisição e envia o token CSRF."""
    from fastapi.testclient import TestClient
    original = TestClient.request

    def request(self, method, url, *args, **kwargs):
        if os.getenv("CTI_TEST_AUTO_LOGIN", "1") == "1" and not getattr(self, "_cti_login_done", False):
            self._cti_login_done = True
            from cti import auth
            if auth.needs_bootstrap():
                auth.create_user(TEST_USER, TEST_PASSWORD, "admin")
            r = original(self, "POST", "/api/auth/login", json={"username": TEST_USER, "password": TEST_PASSWORD})
            self._cti_csrf = r.json().get("csrf_token") if r.status_code == 200 else None
        if getattr(self, "_cti_csrf", None) and method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
            headers = dict(kwargs.get("headers") or {})
            headers.setdefault("X-CSRF-Token", self._cti_csrf)
            kwargs["headers"] = headers
        return original(self, method, url, *args, **kwargs)

    monkeypatch.setattr(TestClient, "request", request)
