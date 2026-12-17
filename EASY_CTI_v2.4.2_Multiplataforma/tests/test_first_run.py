"""v2.4.1: primeiro acesso no próprio dashboard — assistente "crie o administrador" (+ cofre opcional), setup_required,
login automático depois do bootstrap, 409 depois do 1º usuário, limite de tentativas, auditoria, `user-status` e scripts."""
import io
import json
import re
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cti import auth, vault
from cti.api import app

ROOT = Path(__file__).resolve().parents[1]
ADMIN, ADMIN_PW = "admin", "Frase-senha-do-primeiro-acesso-2026"
VAULT_PW = "Outra-frase-so-do-cofre-2026"


@pytest.fixture(autouse=True)
def manual_login(monkeypatch):
    monkeypatch.setenv("CTI_TEST_AUTO_LOGIN", "0")


def _db_dump() -> str:
    from cti.config import settings
    with sqlite3.connect(settings().db_path) as c:
        return "\n".join(str(r) for t in ("auth_audit", "auth_users", "auth_sessions") for r in c.execute(f"SELECT * FROM {t}"))


def test_zero_users_opens_wizard_on_root_dashboard_and_login():
    with TestClient(app) as client:
        for path in ("/", "/dashboard", "/dashboard/", "/docs"):
            r = client.get(path, follow_redirects=False)
            assert r.status_code == 303 and r.headers["location"] == "/login", path
        page = client.get("/login")
        assert page.status_code == 200 and '<body data-setup="1">' in page.text
        assert "Primeiro acesso — crie o administrador" in page.text and "Criar administrador e entrar" in page.text
        assert "frame-ancestors 'none'" in page.headers["content-security-policy"] and page.headers["cache-control"] == "no-store"


def test_zero_users_api_returns_setup_required():
    with TestClient(app) as client:
        for method, path in (("GET", "/api/stats"), ("GET", "/api/auth/me"), ("GET", "/api/admin/vault/status"),
                             ("POST", "/api/ioc/analyze"), ("GET", "/api/auth/users")):
            r = client.request(method, path, json={"indicator": "192.0.2.10"} if method == "POST" else None)
            assert r.status_code == 401, path
            assert r.json()["code"] == "setup_required" and r.json()["setup_url"] == "/login", path
        status = client.get("/api/auth/bootstrap-status").json()
        assert status["needs_bootstrap"] is True and status["password_min_length"] == 12 and status["version"] == "2.4.2"


def test_bootstrap_logs_in_automatically_and_unlocks_dashboard():
    with TestClient(app) as client:
        r = client.post("/api/auth/bootstrap", json={"username": ADMIN, "password": ADMIN_PW})
        assert r.status_code == 200 and r.json()["user"]["role"] == "admin"
        token = r.json()["csrf_token"]
        assert token and auth.COOKIE in r.cookies
        me = client.get("/api/auth/me").json()  # sessão aberta pelo próprio bootstrap, sem novo login
        assert me["user"]["username"] == ADMIN and me["csrf_token"] == token
        assert client.get("/dashboard").status_code == 200
        assert client.get("/login", follow_redirects=False).headers["location"] == "/dashboard"
        assert client.get("/api/stats").status_code == 200
        # CSRF continua exigido normalmente na sessão criada pelo assistente
        assert client.post("/api/auth/password", json={"current_password": ADMIN_PW, "new_password": "x" * 12}).status_code == 403
    with TestClient(app) as other:  # já existe usuário: tela de login normal, API volta a responder auth_required
        page = other.get("/login")
        assert page.status_code == 200 and "data-setup" not in page.text
        assert other.get("/api/stats").json()["code"] == "auth_required"
        assert other.get("/", follow_redirects=False).headers["location"] == "/dashboard"
    assert ADMIN_PW not in _db_dump()


def test_bootstrap_409_after_first_user_and_audit():
    with TestClient(app) as client:
        assert client.post("/api/auth/bootstrap", json={"username": ADMIN, "password": ADMIN_PW}).status_code == 200
    again = TestClient(app).post("/api/auth/bootstrap", json={"username": "outro.admin", "password": "Outra-frase-senha-2026"})
    assert again.status_code == 409
    assert [u["username"] for u in auth.list_users()] == [ADMIN]
    events = auth.list_audit()
    ok = [e for e in events if e["event"] == "bootstrap" and e["outcome"] == "success"]
    assert len(ok) == 1 and "primeiro administrador criado via painel" in ok[0]["detail"]
    assert any(e["event"] == "bootstrap" and e["outcome"] == "refused" and e["username"] == "outro.admin" for e in events)


def test_bootstrap_validation_and_rate_limit(monkeypatch):
    monkeypatch.setenv("CTI_BOOTSTRAP_MAX_ATTEMPTS", "3")
    with TestClient(app) as client:
        for pw in ("curta", "admin", "aaaaaaaaaaaaaaaaaa"):
            assert client.post("/api/auth/bootstrap", json={"username": ADMIN, "password": pw}).status_code == 422
        r = client.post("/api/auth/bootstrap", json={"username": ADMIN, "password": ADMIN_PW})
        assert r.status_code == 429 and r.json()["code"] == "locked" and int(r.headers["retry-after"]) > 0
    assert auth.needs_bootstrap()
    events = auth.list_audit()
    assert sum(e["outcome"] == "invalid" for e in events if e["event"] == "bootstrap") == 3
    assert any(e["outcome"] == "locked" for e in events if e["event"] == "bootstrap")
    assert "aaaaaaaaaaaaaaaaaa" not in _db_dump() and ADMIN_PW not in _db_dump()


def test_optional_vault_step_uses_separate_password():
    with TestClient(app) as client:
        r = client.post("/api/auth/bootstrap", json={"username": ADMIN, "password": ADMIN_PW})
        headers = {"X-CSRF-Token": r.json()["csrf_token"]}
        assert client.get("/api/admin/vault/status").json()["initialized"] is False
        assert client.post("/api/admin/vault/initialize", json={"password": VAULT_PW}).status_code == 403  # sem CSRF
        same = client.post("/api/admin/vault/initialize", json={"password": ADMIN_PW}, headers=headers)
        assert same.status_code == 400 and "diferente da senha de login" in same.json()["detail"]
        assert not vault.is_initialized()
        ok = client.post("/api/admin/vault/initialize", json={"password": VAULT_PW}, headers=headers)
        assert ok.status_code == 200 and ok.json()["admin_token"]
        assert client.get("/api/admin/vault/status").json()["initialized"] is True


def test_vault_step_can_be_skipped():
    with TestClient(app) as client:
        assert client.post("/api/auth/bootstrap", json={"username": ADMIN, "password": ADMIN_PW}).status_code == 200
        assert client.get("/dashboard").status_code == 200 and client.get("/api/stats").status_code == 200
    assert not vault.is_initialized()


def test_auth_disabled_keeps_dev_mode(monkeypatch):
    monkeypatch.setenv("CTI_AUTH_ENABLED", "false")
    with TestClient(app) as client:
        assert client.get("/login", follow_redirects=False).headers["location"] == "/dashboard"
        assert client.get("/api/stats").status_code == 200
        assert client.get("/api/auth/bootstrap-status").json()["needs_bootstrap"] is False


def test_cli_user_status(monkeypatch, capsys):
    from cti import cli
    monkeypatch.setattr(sys, "argv", ["cti", "user-status", "--json"])
    assert cli.main() == 0
    st = json.loads(capsys.readouterr().out)
    assert st == {"users": 0, "admins": 0, "active_admins": 0, "needs_bootstrap": True, "auth_enabled": True}
    monkeypatch.setattr(sys, "argv", ["cti", "user-status"])
    assert cli.main() == 0
    assert "o próprio dashboard" in capsys.readouterr().out
    # alternativa pelo terminal continua funcionando (senha nunca no argv: stdin ou getpass)
    monkeypatch.setattr(sys, "argv", ["cti", "user-add", "primeiro.admin", "--admin", "--password-stdin"])
    monkeypatch.setattr(sys, "stdin", io.StringIO("Frase-senha-da-cli-2026\n"))
    assert cli.main() == 0
    out = capsys.readouterr().out
    assert "Frase-senha-da-cli-2026" not in out
    monkeypatch.setattr(sys, "argv", ["cti", "user-status", "--json"])
    assert cli.main() == 0
    st = json.loads(capsys.readouterr().out)
    assert st["users"] == 1 and st["active_admins"] == 1 and st["needs_bootstrap"] is False
    assert "primeiro.admin" not in json.dumps(st)


def test_wizard_page_and_dashboard_contract():
    page = (ROOT / "docs" / "CTI_v2.4.2_Login.html").read_text(encoding="utf-8")
    for needle in ('id="lgForm"', 'id="lgUser"', 'id="lgPass"', 'id="lgConfirm"', 'id="lgVaultForm"', 'id="lgSkip"',
                   "Primeiro acesso — crie o administrador", "Criar administrador e entrar", "Proteja suas chaves — inicialize o cofre",
                   "não pode ser recuperada", "Pular por agora", "/api/auth/bootstrap", "/api/admin/vault/initialize",
                   "X-CSRF-Token", "ctiFirstRun", "dataset.setup", 'id="lgMeter"', 'id="lgPolicy"'):
        assert needle in page, needle
    assert "console.log" not in page and "localStorage" not in page
    html = (ROOT / "docs" / "CTI_v2.4.2_Dashboard_Completo.html").read_text(encoding="utf-8")
    assert "data.code==='setup_required'" in html and 'id="firstRunBanner"' in html and "firstRunNotice(firstRunFlag())" in html
    assert not (ROOT / "docs" / "CTI_v2.4.0_Login.html").exists()


def test_scripts_announce_web_first_run_without_prompting():
    msg = "o próprio dashboard vai pedir para criar o usuário administrador e a senha"
    for rel in ("scripts/start_ubuntu.sh", "scripts/start_windows.ps1"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "-m cti user-status --json" in text and msg in text, rel
    for rel in ("install_ubuntu.sh", "install_windows.ps1"):
        assert msg in (ROOT / rel).read_text(encoding="utf-8"), rel
    for rel in ("install_ubuntu.sh", "install_windows.ps1", "scripts/start_ubuntu.sh", "scripts/start_windows.ps1"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert not re.search(r"read\s+-[a-z]*s|Read-Host|getpass|user-add [^<]*--interactive", text), rel
    ps = (ROOT / "scripts/start_windows.ps1").read_text(encoding="utf-8")
    assert "[switch]$NoBrowser" in ps and "[Environment]::UserInteractive" in ps
    bash = shutil.which("bash")
    if bash:
        for rel in ("install_ubuntu.sh", "start_ubuntu.sh", "scripts/start_ubuntu.sh"):
            assert subprocess.run([bash, "-n", str(ROOT / rel)], capture_output=True).returncode == 0, rel
