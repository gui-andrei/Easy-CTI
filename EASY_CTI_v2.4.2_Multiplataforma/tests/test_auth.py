"""Autenticação (v2.3.0): hash de senha, bootstrap, sessão por cookie, CSRF, bloqueio, expiração, papéis e auditoria."""
import io
import sqlite3
import sys

import pytest
from fastapi.testclient import TestClient

from cti import auth
from cti.api import app

ADMIN, ADMIN_PW = "chefe.seg", "Frase-senha-do-admin-2026"
ANALYST, ANALYST_PW = "ana.analista", "Frase-senha-analista-2026"


@pytest.fixture(autouse=True)
def manual_login(monkeypatch):
    monkeypatch.setenv("CTI_TEST_AUTO_LOGIN", "0")


def login(client, user=ADMIN, pw=ADMIN_PW):
    r = client.post("/api/auth/login", json={"username": user, "password": pw})
    return r, (r.json().get("csrf_token") if r.status_code == 200 else None)


def set_cookies(r):
    """Set-Cookie da resposta (substituto offline expõe ``set_cookies``; httpx expõe ``headers.get_list``)."""
    return getattr(r, "set_cookies", None) or r.headers.get_list("set-cookie")


def csrf(token):
    return {"X-CSRF-Token": token}


def test_password_hashing_uses_salted_scrypt():
    h1, h2 = auth.hash_password("Uma-senha-boa-2026"), auth.hash_password("Uma-senha-boa-2026")
    assert h1.startswith("scrypt$16384$8$1$") and h1 != h2
    assert auth.verify_password("Uma-senha-boa-2026", h1) and not auth.verify_password("outra-senha-2026", h1)
    assert not auth.verify_password("x", "md5$abc")
    for bad, user in (("curta-123", "u"), ("aaaaaaaaaaaaaaaa", "u"), ("usuario.teste1", "usuario.teste1")):
        with pytest.raises(ValueError):
            auth.validate_password(bad, user)
    with pytest.raises(ValueError):
        auth.validate_username("a b")


def test_unauthenticated_requests_get_401_or_redirect():
    auth.create_user(ADMIN, ADMIN_PW, "admin")  # v2.4.1: sem nenhum usuário a resposta é "setup_required" (tests/test_first_run.py)
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        r = client.get("/api/stats")
        assert r.status_code == 401 and r.json()["code"] == "auth_required"
        r = client.get("/dashboard", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/login"
        assert client.get("/api/knowledge/stats").status_code == 401
        assert client.get("/api/ransomware/status").status_code == 401
        assert client.post("/api/ioc/analyze", json={"indicator": "8.8.8.8"}).status_code == 401
        page = client.get("/login")
        assert page.status_code == 200 and "Acesso restrito" in page.text and "frame-ancestors 'none'" in page.headers["content-security-policy"]


def test_bootstrap_only_once_and_sets_secure_cookie():
    with TestClient(app) as client:
        assert client.get("/api/auth/bootstrap-status").json()["needs_bootstrap"] is True
        assert client.post("/api/auth/bootstrap", json={"username": ADMIN, "password": "curta"}).status_code == 422
        r = client.post("/api/auth/bootstrap", json={"username": ADMIN, "password": ADMIN_PW})
        assert r.status_code == 200 and r.json()["user"]["role"] == "admin" and r.json()["csrf_token"]
        cookie = next(c for c in set_cookies(r) if c.startswith(auth.COOKIE + "="))
        assert "httponly" in cookie.lower() and "samesite=strict" in cookie.lower() and "path=/" in cookie.lower()
        assert client.get("/api/auth/me").json()["user"]["username"] == ADMIN
        assert client.get("/api/auth/bootstrap-status").json()["needs_bootstrap"] is False
        again = TestClient(app).post("/api/auth/bootstrap", json={"username": "outro.admin", "password": "Outra-frase-senha-2026"})
        assert again.status_code == 409
    token = r.cookies[auth.COOKIE]
    with sqlite3.connect(__import__("cti.config", fromlist=["x"]).settings().db_path) as c:
        stored = [row[0] for row in c.execute("SELECT token_hash FROM auth_sessions")]
        hashes = [row[0] for row in c.execute("SELECT password_hash FROM auth_users")]
    assert token not in stored and ADMIN_PW not in "".join(hashes)


def test_login_generic_error_and_lockout_per_user_and_ip(monkeypatch):
    auth.create_user(ADMIN, ADMIN_PW, "admin")
    clock = [1_800_000_000.0]
    monkeypatch.setattr(auth, "_now", lambda: clock[0])
    with TestClient(app) as client:
        wrong = client.post("/api/auth/login", json={"username": ADMIN, "password": "senha-errada-123"})
        ghost = client.post("/api/auth/login", json={"username": "nao.existe", "password": "senha-errada-123"})
        assert wrong.status_code == ghost.status_code == 401
        assert wrong.json()["detail"] == ghost.json()["detail"] == "Usuário ou senha inválidos"
        for _ in range(3):
            assert client.post("/api/auth/login", json={"username": ADMIN, "password": "x" * 12}).status_code == 401
        locked = client.post("/api/auth/login", json={"username": ADMIN, "password": "x" * 12})
        assert locked.status_code == 429 and int(locked.headers["retry-after"]) > 800
        # mesmo com a senha certa, continua bloqueado durante a janela
        assert login(client)[0].status_code == 429
        for _ in range(5):
            client.post("/api/auth/login", json={"username": "nao.existe", "password": "x" * 12})
        assert client.post("/api/auth/login", json={"username": "nao.existe", "password": "x" * 12}).status_code == 429
        clock[0] += 15 * 60 + 1
        r, _ = login(client)
        assert r.status_code == 200
    events = [(e["event"], e["outcome"]) for e in auth.list_audit()]
    assert ("lockout", "locked") in events and ("login", "success") in events and ("login", "failure") in events
    assert all(ADMIN_PW not in str(e) for e in auth.list_audit())


def test_csrf_required_for_state_changes():
    auth.create_user(ADMIN, ADMIN_PW, "admin")
    with TestClient(app) as client:
        _, token = login(client)
        body = {"term": "exemplo-marca", "days": 7}
        r = client.post("/api/news/terms", json=body)
        assert r.status_code == 403 and r.json()["code"] == "csrf"
        assert client.post("/api/news/terms", json=body, headers=csrf("errado")).status_code == 403
        assert client.post("/api/news/terms", json=body, headers=csrf(token)).status_code == 200
        assert client.delete("/api/news/terms", params={"term": "exemplo-marca"}).status_code == 403
        assert client.get("/api/news/terms").status_code == 200  # leitura não exige CSRF


def test_session_idle_and_absolute_expiry(monkeypatch):
    auth.create_user(ADMIN, ADMIN_PW, "admin")
    clock = [1_800_000_000.0]
    monkeypatch.setattr(auth, "_now", lambda: clock[0])
    with TestClient(app) as client:
        login(client)
        clock[0] += 29 * 60
        assert client.get("/api/stats").status_code == 200
        clock[0] += 31 * 60
        assert client.get("/api/stats").status_code == 401           # inatividade > 30 min
        login(client)
        for _ in range(17):                                            # ativo, mas além de 8 h
            clock[0] += 29 * 60
            last = client.get("/api/stats").status_code
        assert last == 401
    assert any(e["event"] == "session_expired" for e in auth.list_audit())


def test_logout_invalidates_session():
    auth.create_user(ADMIN, ADMIN_PW, "admin")
    with TestClient(app) as client:
        r, token = login(client)
        old = r.cookies[auth.COOKIE]
        out = client.post("/api/auth/logout", headers=csrf(token))
        assert out.status_code == 200 and any("max-age=0" in c.lower() for c in set_cookies(out))
        assert client.get("/api/auth/me").status_code == 401
        assert client.get("/api/auth/me", headers={"Cookie": f"{auth.COOKIE}={old}"}).status_code == 401


def test_roles_admin_vs_analyst():
    auth.create_user(ADMIN, ADMIN_PW, "admin")
    auth.create_user(ANALYST, ANALYST_PW, "analista")
    with TestClient(app) as client:
        _, token = login(client, ANALYST, ANALYST_PW)
        assert client.get("/api/stats").status_code == 200
        assert client.get("/api/admin/vault/status").status_code == 200
        for method, path in (("GET", "/api/admin/secrets"), ("GET", "/api/auth/users"), ("GET", "/api/auth/audit")):
            assert client.request(method, path).status_code == 403
        assert client.post("/api/knowledge/migrate", json={}, headers=csrf(token)).status_code == 403
        assert client.post("/api/knowledge/attack/import", json={}, headers=csrf(token)).status_code == 403
        assert client.post("/api/ransomware/import/grupoexemplo", json={}, headers=csrf(token)).status_code == 403
        assert client.post("/api/auth/users", json={"username": "x.y.z", "password": "Frase-senha-nova-2026"},
                           headers=csrf(token)).status_code == 403
    with TestClient(app) as client:
        _, token = login(client)
        assert client.get("/api/auth/users").status_code == 200
        assert client.post("/api/knowledge/migrate", json={}, headers=csrf(token)).status_code == 200


def test_user_management_and_password_change():
    auth.create_user(ADMIN, ADMIN_PW, "admin")
    with TestClient(app) as admin:
        _, t = login(admin)
        r = admin.post("/api/auth/users", json={"username": ANALYST, "password": ANALYST_PW, "role": "analista"}, headers=csrf(t))
        assert r.status_code == 200 and r.json()["role"] == "analista" and "password_hash" not in r.json()
        assert admin.post("/api/auth/users", json={"username": ANALYST, "password": ANALYST_PW}, headers=csrf(t)).status_code == 422
        uid = r.json()["id"]
        me = admin.get("/api/auth/me").json()["user"]["id"]
        assert admin.post(f"/api/auth/users/{me}/active", json={"active": False}, headers=csrf(t)).status_code == 422
        with TestClient(app) as analyst:
            _, ta = login(analyst, ANALYST, ANALYST_PW)
            assert analyst.get("/api/stats").status_code == 200
            assert admin.post(f"/api/auth/users/{uid}/active", json={"active": False}, headers=csrf(t)).json()["active"] is False
            assert analyst.get("/api/stats").status_code == 401           # sessão encerrada ao desativar
            assert login(analyst, ANALYST, ANALYST_PW)[0].status_code == 401
        admin.post(f"/api/auth/users/{uid}/active", json={"active": True}, headers=csrf(t))
        assert admin.post(f"/api/auth/users/{uid}/password", json={"password": "Nova-frase-senha-2026"}, headers=csrf(t)).status_code == 200
        assert admin.post("/api/auth/users/999/password", json={"password": "Nova-frase-senha-2026"}, headers=csrf(t)).status_code == 404
        with TestClient(app) as analyst:
            _, ta = login(analyst, ANALYST, "Nova-frase-senha-2026")
            bad = analyst.post("/api/auth/password", json={"current_password": "errada-errada-1", "new_password": "Mais-uma-frase-2026"},
                               headers=csrf(ta))
            assert bad.status_code == 400
            ok = analyst.post("/api/auth/password", json={"current_password": "Nova-frase-senha-2026",
                                                          "new_password": "Mais-uma-frase-2026"}, headers=csrf(ta))
            assert ok.status_code == 200 and analyst.get("/api/stats").status_code == 200
        assert len(admin.get("/api/auth/users").json()["users"]) == 2
        assert {e["event"] for e in admin.get("/api/auth/audit").json()["events"]} >= {"user_create", "user_disable", "password_reset",
                                                                                       "password_change", "login"}


def test_last_admin_cannot_be_disabled():
    a = auth.create_user(ADMIN, ADMIN_PW, "admin")
    other = auth.create_user("segundo.admin", "Outra-frase-senha-2026", "admin")
    auth.set_active(other["id"], False, a)
    with pytest.raises(ValueError):
        auth.set_active(a["id"], False, {"id": 999, "username": "x"})


def test_auth_disabled_only_for_local_dev(monkeypatch):
    monkeypatch.setenv("CTI_AUTH_ENABLED", "false")
    with TestClient(app) as client:
        assert client.get("/api/stats").status_code == 200
        assert client.get("/health").json()["auth"] == "desativada"
        assert "DESATIVADA" in client.get("/api/auth/me").json()["warning"]
        # importação em massa sem autenticação exige a sessão do cofre
        assert client.post("/api/knowledge/migrate", json={}).status_code == 403
    from cti.config import settings
    monkeypatch.setenv("CTI_ALLOW_REMOTE", "true")
    monkeypatch.setenv("CTI_HOST", "0.0.0.0")
    with pytest.raises(RuntimeError):
        settings().validate_network_binding()


def test_cli_user_add(monkeypatch, capsys):
    from cti import cli
    monkeypatch.setattr(sys, "argv", ["cti", "user-add", "primeiro.admin", "--admin", "--password-stdin"])
    monkeypatch.setattr(sys, "stdin", io.StringIO("Frase-senha-da-cli-2026\n"))
    assert cli.main() == 0
    assert "papel admin" in capsys.readouterr().out
    assert auth.list_users()[0]["role"] == "admin" and not auth.needs_bootstrap()
    monkeypatch.setattr(sys, "stdin", io.StringIO("curta\n"))
    monkeypatch.setattr(sys, "argv", ["cti", "user-add", "outro.usuario", "--password-stdin"])
    assert cli.main() == 2
