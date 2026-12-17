from __future__ import annotations

import base64
import hashlib
import os
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone
from typing import Any
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from .db import init_db

ALLOWED_SECRETS = {
    "VT_API_KEY": "VirusTotal",
    "HYBRID_ANALYSIS_API_KEY": "Hybrid Analysis",
    "MALWAREBAZAAR_API_KEY": "abuse.ch (MalwareBazaar, ThreatFox e URLhaus)",
    "OTX_API_KEY": "AlienVault OTX",
    "ABUSEIPDB_API_KEY": "AbuseIPDB",
    "URLSCAN_API_KEY": "URLScan.io",
    "NVD_API_KEY": "NVD",
    "YOUTUBE_API_KEY": "YouTube Data API (redes sociais)",
    "BRAVE_SEARCH_API_KEY": "Brave Search API (Instagram, Facebook, TikTok, LinkedIn e X)",
    "GITHUB_TOKEN": "GitHub (busca de código público por vazamentos)",
    "CLOUDFLARE_API_TOKEN": "Cloudflare Radar (ataques e quedas de internet)",
    "AI_PROVIDER_API_KEY": "Provedor de IA compatível com OpenAI",
    "SPIDERFOOT_CREDENTIALS": "SpiderFoot (usuário:senha da interface web, opcional)",
    "RANSOMWARE_LIVE_API_KEY": "ransomware.live PRO (chave gratuita em ransomware.live/my)",
    "SHODAN_API_KEY": "Shodan REST API (paga; sem chave usa o InternetDB gratuito)",
    "SUBFINDER_PROVIDER_CONFIG": "subfinder: conteúdo do provider-config.yaml (chaves de provedores, opcional)",
    "ELASTICSEARCH_API_KEY": "Elasticsearch/OpenSearch do CTI: API key (preferida; valor \"encoded\" ou id:api_key)",
    "ELASTICSEARCH_CREDENTIALS": "Elasticsearch/OpenSearch do CTI: usuário:senha (alternativa à API key)",
    "FALCON_CLIENT_CREDENTIALS": "CrowdStrike Falcon: client_id:client_secret (OAuth2, escopos IOC Management e Alerts)",
    "WAZUH_API_CREDENTIALS": "Wazuh API do manager: usuário:senha (gera o JWT; listas CDB)",
    "WAZUH_INDEXER_CREDENTIALS": "Indexador do Wazuh: usuário:senha SOMENTE LEITURA em wazuh-alerts-*",
    **{f"FEED_CREDENTIAL_{i}": f"Feed TAXII/RSS/CSV/JSON — credencial {i} (usuário:senha, API key ou token)" for i in range(1, 7)},
    # v2.4.0 (etapa 4) — ProjectDiscovery
    "PDCP_API_KEY": "ProjectDiscovery Cloud: chave gratuita (obrigatória no asnmap; recomendada no vulnx)",
    "UNCOVER_CENSYS_CREDENTIALS": "uncover: Censys (api_id:api_secret)",
    "UNCOVER_FOFA_CREDENTIALS": "uncover: FOFA (e-mail:chave)",
    "UNCOVER_ZOOMEYE_API_KEY": "uncover: ZoomEye (chave)",
    "UNCOVER_NETLAS_API_KEY": "uncover: Netlas (chave)",
    "UNCOVER_HUNTER_API_KEY": "uncover: Hunter (chave)",
    "NOTIFY_TEAMS_WEBHOOK": "notify: URL do webhook do Microsoft Teams (HTTPS)",
    "NOTIFY_SLACK_WEBHOOK": "notify: URL do incoming webhook do Slack (HTTPS)",
    "NOTIFY_DISCORD_WEBHOOK": "notify: URL do webhook do Discord (HTTPS)",
    "NOTIFY_SMTP_CREDENTIALS": "notify: e-mail SMTP (usuário:senha; servidor e destinatários nas configurações)",
}
SESSION_TTL = 15 * 60
VERIFIER = b"cti-vault-v1"
# Verificador dos cofres criados na v1.0.0 (nome anterior do projeto), mantido para
# que cofres existentes continuem abrindo com a mesma senha após a atualização.
# Só o SHA-256 do texto antigo é guardado (o texto em si não faz parte do projeto).
LEGACY_VERIFIER_SHA256 = "529beb598b85539a2197f1c8ba3db9857d6d15cbc0ba92840eea50754eaccff7"
_lock = threading.RLock()
_sessions: dict[str, tuple[bytes, float]] = {}
_runtime_key: bytes | None = None


def _schema(conn: sqlite3.Connection) -> None:
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS vault_meta (id INTEGER PRIMARY KEY CHECK(id=1), salt BLOB NOT NULL, verifier BLOB NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS secrets_vault (name TEXT PRIMARY KEY, encrypted_value BLOB NOT NULL, updated_at TEXT NOT NULL);
    """)


def _connect() -> sqlite3.Connection:
    path = init_db()
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    _schema(conn)
    return conn


def _derive(password: str, salt: bytes) -> bytes:
    if len(password) < 12:
        raise ValueError("A senha administrativa deve ter ao menos 12 caracteres")
    kdf = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1)
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def is_initialized() -> bool:
    with _connect() as conn:
        return conn.execute("SELECT 1 FROM vault_meta WHERE id=1").fetchone() is not None


def initialize(password: str) -> str:
    global _runtime_key
    salt = os.urandom(16)
    key = _derive(password, salt)
    verifier = Fernet(key).encrypt(VERIFIER)
    now = datetime.now(timezone.utc).isoformat()
    with _lock, _connect() as conn:
        if conn.execute("SELECT 1 FROM vault_meta WHERE id=1").fetchone():
            raise ValueError("O cofre já foi inicializado")
        conn.execute("INSERT INTO vault_meta(id,salt,verifier,created_at) VALUES (1,?,?,?)", (salt, verifier, now))
        conn.commit()
        _runtime_key = key
    return _new_session(key)


def _new_session(key: bytes) -> str:
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode()).hexdigest()
    with _lock:
        now = time.time()
        for old, (_, expiry) in list(_sessions.items()):
            if expiry <= now: _sessions.pop(old, None)
        _sessions[digest] = (key, now + SESSION_TTL)
    return token


def login(password: str) -> str:
    global _runtime_key
    with _connect() as conn:
        row = conn.execute("SELECT salt,verifier FROM vault_meta WHERE id=1").fetchone()
    if not row:
        raise ValueError("O cofre ainda não foi inicializado")
    try:
        key = _derive(password, bytes(row["salt"]))
        plain = Fernet(key).decrypt(bytes(row["verifier"]))
        if plain != VERIFIER and hashlib.sha256(plain).hexdigest() != LEGACY_VERIFIER_SHA256:
            raise InvalidToken
    except (InvalidToken, ValueError) as exc:
        raise PermissionError("Credenciais administrativas inválidas") from exc
    with _lock:
        _runtime_key = key
    return _new_session(key)


def _session_key(token: str) -> bytes:
    if not token:
        raise PermissionError("Sessão administrativa necessária")
    digest = hashlib.sha256(token.encode()).hexdigest()
    with _lock:
        item = _sessions.get(digest)
        if not item or item[1] <= time.time():
            _sessions.pop(digest, None)
            raise PermissionError("Sessão administrativa inválida ou expirada")
        _sessions[digest] = (item[0], time.time() + SESSION_TTL)
        return item[0]


def check_session(token: str | None) -> bool:
    """Indica se o token pertence a uma sessão administrativa válida (renova o prazo)."""
    try:
        _session_key(token or "")
        return True
    except PermissionError:
        return False


def list_status(token: str) -> list[dict[str, Any]]:
    _session_key(token)
    with _connect() as conn:
        rows = {row["name"]: row["updated_at"] for row in conn.execute("SELECT name,updated_at FROM secrets_vault")}
    return [{"name": name, "label": label, "configured": name in rows, "masked": "••••••••" if name in rows else "", "updated_at": rows.get(name)} for name, label in ALLOWED_SECRETS.items()]


def set_secret(token: str, name: str, value: str) -> None:
    key = _session_key(token)
    if name not in ALLOWED_SECRETS:
        raise ValueError("Conector não permitido")
    value = value.strip()
    if not (8 <= len(value) <= 4096):
        raise ValueError("Chave fora do tamanho permitido")
    encrypted = Fernet(key).encrypt(value.encode("utf-8"))
    now = datetime.now(timezone.utc).isoformat()
    with _connect() as conn:
        conn.execute("INSERT INTO secrets_vault(name,encrypted_value,updated_at) VALUES (?,?,?) ON CONFLICT(name) DO UPDATE SET encrypted_value=excluded.encrypted_value,updated_at=excluded.updated_at", (name, encrypted, now))
        conn.commit()


def delete_secret(token: str, name: str) -> None:
    _session_key(token)
    if name not in ALLOWED_SECRETS: raise ValueError("Conector não permitido")
    with _connect() as conn:
        conn.execute("DELETE FROM secrets_vault WHERE name=?", (name,)); conn.commit()


def get_secret(token: str, name: str) -> str:
    key = _session_key(token)
    return _decrypt(name, key)


def is_unlocked() -> bool:
    """Indica se o cofre foi aberto nesta execução da API (sem revelar nada)."""
    with _lock:
        return _runtime_key is not None


def get_runtime_secret(name: str) -> str:
    with _lock:
        key = _runtime_key
    if not key:
        return ""
    try:
        return _decrypt(name, key)
    except Exception:
        return ""


def _decrypt(name: str, key: bytes) -> str:
    with _connect() as conn:
        row = conn.execute("SELECT encrypted_value FROM secrets_vault WHERE name=?", (name,)).fetchone()
    if not row: return ""
    try:
        return Fernet(key).decrypt(bytes(row["encrypted_value"])).decode("utf-8")
    except InvalidToken as exc:
        raise PermissionError("Não foi possível descriptografar o cofre") from exc


def logout(token: str) -> None:
    digest = hashlib.sha256(token.encode()).hexdigest()
    with _lock: _sessions.pop(digest, None)

def audit(action: str, name: str | None, outcome: str, client: str = "local") -> None:
    now = datetime.now(timezone.utc).isoformat()
    with _connect() as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS vault_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, action TEXT NOT NULL, secret_name TEXT, outcome TEXT NOT NULL, client TEXT NOT NULL)")
        conn.execute("INSERT INTO vault_audit(created_at,action,secret_name,outcome,client) VALUES (?,?,?,?,?)", (now, action[:40], name if name in ALLOWED_SECRETS else None, outcome[:40], client[:80]))
        conn.commit()
