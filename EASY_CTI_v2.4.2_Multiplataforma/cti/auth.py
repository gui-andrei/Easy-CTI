"""Autenticação de usuários do CTI (v2.3.0).

* Usuários em SQLite (``auth_users``) com papéis ``admin`` e ``analista``; senhas com scrypt
  (``hashlib.scrypt``, sal aleatório por usuário) e política mínima de 12 caracteres.
* Sessão por cookie ``HttpOnly`` + ``SameSite=Strict`` com token aleatório guardado no servidor
  somente como hash SHA-256; expiração por inatividade (30 min) e absoluta (8 h), configuráveis.
* CSRF: token aleatório por sessão (sincronizador, guardado junto da sessão no servidor) exigido no
  cabeçalho ``X-CSRF-Token`` em toda requisição que altera estado; o dashboard o obtém em ``/api/auth/me``.
* Bloqueio: 5 falhas em 15 min por usuário+IP → 15 min de bloqueio (vale também para usuários
  inexistentes, para não revelar quais existem); mensagem genérica "Usuário ou senha inválidos".
* Auditoria (``auth_audit``) de login, falha, bloqueio, logout, criação/alteração de usuários.

O cofre de credenciais (``vault.py``) continua com senha própria e separada: o login decide quem
acessa o CTI; a senha do cofre decide quem pode ver/alterar chaves de API (somente papel admin).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from typing import Any

from .db import connection

COOKIE = "cti_session"
ROLES = ("admin", "analista")
USER_RE = re.compile(r"^[A-Za-z0-9._@-]{3,64}$")
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 14, 8, 1
MIN_PASSWORD = 12
GENERIC_ERROR = "Usuário ou senha inválidos"
DEV_USER = {"id": 0, "username": "dev-local", "role": "admin", "auth_disabled": True}

SCHEMA = """
CREATE TABLE IF NOT EXISTS auth_users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL,
 role TEXT NOT NULL CHECK (role IN ('admin','analista')), active INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL, last_login TEXT, password_changed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_sessions (
 token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, csrf_token TEXT NOT NULL, created_at REAL NOT NULL,
 last_seen REAL NOT NULL, expires_at REAL NOT NULL, ip TEXT, user_agent TEXT
);
CREATE TABLE IF NOT EXISTS auth_failures (username TEXT NOT NULL, ip TEXT NOT NULL, at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS auth_failures_key ON auth_failures(username, ip, at);
CREATE TABLE IF NOT EXISTS auth_audit (
 id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, event TEXT NOT NULL, username TEXT, ip TEXT,
 outcome TEXT NOT NULL, detail TEXT
);
"""


class AuthFailed(PermissionError):
    pass


class Locked(PermissionError):
    def __init__(self, retry_after: int):
        super().__init__(f"Muitas tentativas. Tente novamente em {max(1, round(retry_after / 60))} min.")
        self.retry_after = int(retry_after)


# ----------------------------------------------------------------------------- configuração
def _env_int(name: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(os.getenv(name, str(default)))))
    except ValueError:
        return default


def enabled() -> bool:
    return os.getenv("CTI_AUTH_ENABLED", "true").strip().lower() not in {"0", "false", "no", "off"}


def idle_seconds() -> int:
    return _env_int("CTI_AUTH_IDLE_MINUTES", 30, 5, 480) * 60


def absolute_seconds() -> int:
    return _env_int("CTI_AUTH_ABSOLUTE_HOURS", 8, 1, 72) * 3600


def max_failures() -> int:
    return _env_int("CTI_AUTH_MAX_FAILURES", 5, 3, 20)


def lockout_seconds() -> int:
    return _env_int("CTI_AUTH_LOCKOUT_MINUTES", 15, 1, 1440) * 60


def cookie_secure() -> bool:
    return os.getenv("CTI_AUTH_COOKIE_SECURE", "false").strip().lower() in {"1", "true", "yes", "on"}


def _now() -> float:
    return time.time()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _conn():
    ctx = connection()
    conn = ctx.__enter__()
    conn.executescript(SCHEMA)
    return ctx, conn


def _run(fn):
    ctx, conn = _conn()
    try:
        return fn(conn)
    finally:
        ctx.__exit__(None, None, None)


# ----------------------------------------------------------------------------- senhas
def hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32, maxmem=64 * 1024 * 1024)
    b64 = lambda b: base64.b64encode(b).decode()
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${b64(salt)}${b64(dk)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, dk = stored.split("$")
        if algo != "scrypt":
            return False
        calc = hashlib.scrypt(password.encode("utf-8"), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
                              dklen=32, maxmem=64 * 1024 * 1024)
        return hmac.compare_digest(calc, base64.b64decode(dk))
    except (ValueError, TypeError):
        return False


_DUMMY_HASH: str | None = None


def _dummy_verify(password: str) -> None:
    """Mesmo custo de verificação para usuários inexistentes (evita enumeração por tempo)."""
    global _DUMMY_HASH
    _DUMMY_HASH = _DUMMY_HASH or hash_password(secrets.token_urlsafe(16))
    verify_password(password, _DUMMY_HASH)


def validate_username(username: str) -> str:
    username = str(username or "").strip()
    if not USER_RE.fullmatch(username):
        raise ValueError("Usuário inválido: use 3 a 64 caracteres (letras, números, ponto, hífen, sublinhado ou @).")
    return username


def validate_password(password: str, username: str = "") -> str:
    if not isinstance(password, str) or len(password) < MIN_PASSWORD:
        raise ValueError(f"A senha deve ter ao menos {MIN_PASSWORD} caracteres.")
    if len(password) > 256:
        raise ValueError("A senha deve ter no máximo 256 caracteres.")
    if username and password.strip().lower() == username.strip().lower():
        raise ValueError("A senha não pode ser igual ao usuário.")
    if len(set(password)) < 4:
        raise ValueError("A senha é repetitiva demais; use uma frase-senha.")
    return password


# ----------------------------------------------------------------------------- auditoria
def audit(event: str, username: str | None, ip: str | None, outcome: str, detail: str = "", conn: sqlite3.Connection | None = None) -> None:
    row = (_now_iso(), event[:40], (username or "")[:64] or None, (ip or "")[:80] or None, outcome[:20], detail[:300])
    sql = "INSERT INTO auth_audit(created_at,event,username,ip,outcome,detail) VALUES (?,?,?,?,?,?)"
    if conn is not None:
        conn.execute(sql, row)
    else:
        _run(lambda c: c.execute(sql, row))


def list_audit(limit: int = 200) -> list[dict[str, Any]]:
    return _run(lambda c: [dict(r) for r in c.execute("SELECT * FROM auth_audit ORDER BY id DESC LIMIT ?",
                                                      (max(1, min(2000, int(limit))),))])


# ----------------------------------------------------------------------------- usuários
def _public(row: sqlite3.Row | dict) -> dict[str, Any]:
    d = dict(row)
    return {k: d.get(k) for k in ("id", "username", "role", "active", "created_at", "updated_at", "last_login", "password_changed_at")} | \
        {"active": bool(d.get("active"))}


def count_users() -> int:
    return _run(lambda c: c.execute("SELECT COUNT(*) FROM auth_users").fetchone()[0])


def needs_bootstrap() -> bool:
    return count_users() == 0


def list_users() -> list[dict[str, Any]]:
    return _run(lambda c: [_public(r) for r in c.execute("SELECT * FROM auth_users ORDER BY username")])


def _insert_user(c: sqlite3.Connection, username: str, password: str, role: str) -> dict[str, Any]:
    if role not in ROLES:
        raise ValueError("Papel inválido: use admin ou analista.")
    now = _now_iso()
    try:
        cur = c.execute("INSERT INTO auth_users(username,password_hash,role,active,created_at,updated_at,password_changed_at) "
                        "VALUES (?,?,?,1,?,?,?)", (username, hash_password(password), role, now, now, now))
    except sqlite3.IntegrityError as exc:
        raise ValueError("Já existe um usuário com esse nome.") from exc
    return _public(c.execute("SELECT * FROM auth_users WHERE id=?", (cur.lastrowid,)).fetchone())


def create_user(username: str, password: str, role: str = "analista", actor: str | None = None, ip: str | None = None) -> dict[str, Any]:
    username = validate_username(username)
    validate_password(password, username)

    def go(c):
        user = _insert_user(c, username, password, role)
        audit("user_create", username, ip, "success", f"papel {role}; por {actor or 'CLI'}", c)
        return user
    return _run(go)


def user_status() -> dict[str, Any]:
    """v2.4.1: contagem de usuários para o primeiro acesso (``python -m cti user-status``) — sem nomes nem segredos."""
    def go(c):
        total, admins, active_admins = c.execute(
            "SELECT COUNT(*), COALESCE(SUM(role='admin'),0), COALESCE(SUM(role='admin' AND active=1),0) FROM auth_users").fetchone()
        return {"users": int(total), "admins": int(admins), "active_admins": int(active_admins), "needs_bootstrap": int(total) == 0}
    return _run(go)


BOOTSTRAP_KEY = "#bootstrap"


def bootstrap_max_attempts() -> int:
    return _env_int("CTI_BOOTSTRAP_MAX_ATTEMPTS", 10, 1, 100)


def bootstrap_throttle(ip: str | None) -> int:
    """v2.4.1: limite de tentativas de criação do 1º administrador por IP (padrão 10 em 15 min).
    Registra a tentativa e devolve 0 (liberado) ou os segundos de espera."""
    ip = (ip or "desconhecido")[:80]
    window = lockout_seconds()

    def go(c):
        now = _now()
        rows = [r[0] for r in c.execute("SELECT at FROM auth_failures WHERE username=? AND ip=? AND at>? ORDER BY at ASC",
                                        (BOOTSTRAP_KEY, ip, now - window))]
        if len(rows) >= bootstrap_max_attempts():
            audit("bootstrap", None, ip, "locked", f"limite de {bootstrap_max_attempts()} tentativas", c)
            return max(1, int(rows[0] + window - now))
        c.execute("INSERT INTO auth_failures(username,ip,at) VALUES (?,?,?)", (BOOTSTRAP_KEY, ip, now))
        return 0
    return _run(go)


def password_matches(user_id: int, password: str) -> bool:
    """True se ``password`` é a senha de login do usuário (usado para recusar a mesma senha no cofre)."""
    row = _run(lambda c: c.execute("SELECT password_hash FROM auth_users WHERE id=?", (int(user_id),)).fetchone())
    return bool(row) and verify_password(password or "", row["password_hash"])


def bootstrap(username: str, password: str, ip: str | None = None, via: str = "painel") -> dict[str, Any]:
    """Cria o primeiro administrador — somente quando ainda não existe nenhum usuário."""
    try:
        username = validate_username(username)
        validate_password(password, username)
    except ValueError as exc:
        audit("bootstrap", str(username or "")[:64], ip, "invalid", str(exc)[:200])
        raise

    def go(c):
        c.execute("BEGIN IMMEDIATE")
        if c.execute("SELECT COUNT(*) FROM auth_users").fetchone()[0]:
            c.execute("ROLLBACK")
            audit("bootstrap", username, ip, "refused", "já existem usuários")
            raise PermissionError("O administrador inicial já foi criado. Entre com usuário e senha.")
        user = _insert_user(c, username, password, "admin")
        audit("bootstrap", username, ip, "success", f"primeiro administrador criado via {via}", c)
        c.execute("COMMIT")
        return user
    return _run(go)


def _admins_active(c: sqlite3.Connection) -> int:
    return c.execute("SELECT COUNT(*) FROM auth_users WHERE role='admin' AND active=1").fetchone()[0]


def set_active(user_id: int, active: bool, actor: dict[str, Any], ip: str | None = None) -> dict[str, Any]:
    def go(c):
        row = c.execute("SELECT * FROM auth_users WHERE id=?", (int(user_id),)).fetchone()
        if not row:
            raise LookupError("Usuário não encontrado.")
        if not active and row["id"] == actor.get("id"):
            raise ValueError("Você não pode desativar o próprio usuário.")
        if not active and row["role"] == "admin" and row["active"] and _admins_active(c) <= 1:
            raise ValueError("Não é possível desativar o último administrador ativo.")
        c.execute("UPDATE auth_users SET active=?, updated_at=? WHERE id=?", (int(bool(active)), _now_iso(), row["id"]))
        if not active:
            c.execute("DELETE FROM auth_sessions WHERE user_id=?", (row["id"],))
        audit("user_enable" if active else "user_disable", row["username"], ip, "success", f"por {actor.get('username')}", c)
        return _public(c.execute("SELECT * FROM auth_users WHERE id=?", (row["id"],)).fetchone())
    return _run(go)


def reset_password(user_id: int, new_password: str, actor: dict[str, Any], ip: str | None = None) -> dict[str, Any]:
    def go(c):
        row = c.execute("SELECT * FROM auth_users WHERE id=?", (int(user_id),)).fetchone()
        if not row:
            raise LookupError("Usuário não encontrado.")
        validate_password(new_password, row["username"])
        now = _now_iso()
        c.execute("UPDATE auth_users SET password_hash=?, updated_at=?, password_changed_at=? WHERE id=?",
                  (hash_password(new_password), now, now, row["id"]))
        c.execute("DELETE FROM auth_sessions WHERE user_id=?", (row["id"],))
        c.execute("DELETE FROM auth_failures WHERE username=?", (row["username"].lower(),))
        audit("password_reset", row["username"], ip, "success", f"por {actor.get('username')}; sessões encerradas", c)
        return _public(c.execute("SELECT * FROM auth_users WHERE id=?", (row["id"],)).fetchone())
    return _run(go)


def change_password(user: dict[str, Any], current: str, new_password: str, keep_session: str | None, ip: str | None = None) -> None:
    def go(c):
        row = c.execute("SELECT * FROM auth_users WHERE id=?", (int(user["id"]),)).fetchone()
        if not row or not verify_password(current, row["password_hash"]):
            audit("password_change", user.get("username"), ip, "failure", "senha atual incorreta", c)
            raise AuthFailed("Senha atual incorreta.")
        validate_password(new_password, row["username"])
        if verify_password(new_password, row["password_hash"]):
            raise ValueError("A nova senha deve ser diferente da atual.")
        now = _now_iso()
        c.execute("UPDATE auth_users SET password_hash=?, updated_at=?, password_changed_at=? WHERE id=?",
                  (hash_password(new_password), now, now, row["id"]))
        c.execute("DELETE FROM auth_sessions WHERE user_id=? AND token_hash<>?", (row["id"], _digest(keep_session or "")))
        audit("password_change", row["username"], ip, "success", "outras sessões encerradas", c)
    _run(go)


# ----------------------------------------------------------------------------- login, sessão e CSRF
def _locked_for(c: sqlite3.Connection, key: str, ip: str) -> int:
    window = lockout_seconds()
    now = _now()
    rows = [r[0] for r in c.execute("SELECT at FROM auth_failures WHERE username=? AND ip=? AND at>? ORDER BY at DESC",
                                    (key, ip, now - window))]
    if len(rows) >= max_failures():
        return max(1, int(rows[0] + window - now))
    return 0


def login(username: str, password: str, ip: str, user_agent: str = "") -> dict[str, Any]:
    key, ip = str(username or "").strip().lower()[:64], (ip or "desconhecido")[:80]

    def go(c):
        c.execute("DELETE FROM auth_failures WHERE at<?", (_now() - 86400,))
        wait = _locked_for(c, key, ip)
        if wait:
            audit("login", key, ip, "locked", f"bloqueado por {wait} s", c)
            raise Locked(wait)
        row = c.execute("SELECT * FROM auth_users WHERE username=?", (key,)).fetchone()
        ok = bool(row) and verify_password(password or "", row["password_hash"])
        if not row:
            _dummy_verify(password or "")
        if not ok or not row["active"]:
            c.execute("INSERT INTO auth_failures(username,ip,at) VALUES (?,?,?)", (key, ip, _now()))
            audit("login", key, ip, "failure", "usuário inativo" if (ok and row and not row["active"]) else "credenciais inválidas", c)
            c.commit()
            wait = _locked_for(c, key, ip)
            if wait:
                audit("lockout", key, ip, "locked", f"{max_failures()} falhas; bloqueio de {lockout_seconds() // 60} min", c)
                c.commit()
                raise Locked(wait)
            raise AuthFailed(GENERIC_ERROR)
        c.execute("DELETE FROM auth_failures WHERE username=? AND ip=?", (key, ip))
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        now = _now()
        c.execute("DELETE FROM auth_sessions WHERE expires_at<? OR last_seen<?", (now, now - idle_seconds()))
        c.execute("INSERT INTO auth_sessions(token_hash,user_id,csrf_token,created_at,last_seen,expires_at,ip,user_agent) "
                  "VALUES (?,?,?,?,?,?,?,?)", (_digest(token), row["id"], csrf, now, now, now + absolute_seconds(), ip,
                                               (user_agent or "")[:200]))
        c.execute("UPDATE auth_users SET last_login=? WHERE id=?", (_now_iso(), row["id"]))
        audit("login", row["username"], ip, "success", "", c)
        return {"token": token, "csrf_token": csrf, "user": _public(row), "expires_at": now + absolute_seconds(),
                "idle_seconds": idle_seconds()}
    return _run(go)


def session_user(token: str | None, touch: bool = True) -> dict[str, Any] | None:
    if not token or len(token) > 200:
        return None

    def go(c):
        now = _now()
        row = c.execute("SELECT s.*, u.username, u.role, u.active FROM auth_sessions s JOIN auth_users u ON u.id=s.user_id "
                        "WHERE s.token_hash=?", (_digest(token),)).fetchone()
        if not row:
            return None
        if not row["active"] or row["expires_at"] <= now or now - row["last_seen"] > idle_seconds():
            c.execute("DELETE FROM auth_sessions WHERE token_hash=?", (row["token_hash"],))
            reason = "inativo" if not row["active"] else ("expiração absoluta" if row["expires_at"] <= now else "inatividade")
            audit("session_expired", row["username"], row["ip"], "info", reason, c)
            return None
        if touch and now - row["last_seen"] > 30:
            c.execute("UPDATE auth_sessions SET last_seen=? WHERE token_hash=?", (now, row["token_hash"]))
        return {"id": row["user_id"], "username": row["username"], "role": row["role"], "csrf_token": row["csrf_token"],
                "expires_at": row["expires_at"], "idle_deadline": max(now, row["last_seen"]) + idle_seconds(),
                "session_hash": row["token_hash"]}
    return _run(go)


def check_csrf(user: dict[str, Any], header_value: str | None) -> bool:
    expected = user.get("csrf_token") or ""
    return bool(header_value) and bool(expected) and hmac.compare_digest(str(header_value).encode(), expected.encode())


def logout(token: str | None, username: str | None = None, ip: str | None = None) -> None:
    if token:
        _run(lambda c: c.execute("DELETE FROM auth_sessions WHERE token_hash=?", (_digest(token),)))
    audit("logout", username, ip, "success")


def public_user(user: dict[str, Any]) -> dict[str, Any]:
    return {k: user.get(k) for k in ("id", "username", "role", "expires_at", "idle_deadline", "auth_disabled") if k in user}
