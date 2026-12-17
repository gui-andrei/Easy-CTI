"""Testes adicionados na v1.1.0."""
import os
import sqlite3
from cryptography.fernet import Fernet
from cti import db, vault
from cti.config import _migrate_legacy_db, settings


def test_stats_aggregates():
    db.save_investigation("a.com", "domain", 80, "alto", "x", {})
    db.save_investigation("b.com", "domain", 40, "médio", "x", {})
    db.save_investigation("8.8.8.8", "ipv4", 0, "baixo", "x", {})
    s = db.stats()
    assert s["total"] == 3 and s["last_7_days"] == 3
    assert s["by_verdict"] == {"alto": 1, "médio": 1, "baixo": 1}
    assert s["by_type"] == {"domain": 2, "ipv4": 1}
    assert s["top"][0]["indicator"] == "a.com"
    assert sum(r["count"] for r in s["timeline"]) == 3


def test_legacy_vault_still_opens(monkeypatch):
    """Cofres criados na v1.0.0 continuam abrindo com a mesma senha. v2.4.0: o projeto guarda só o SHA-256 do verificador
    antigo; o teste usa um verificador legado sintético com o mesmo mecanismo (comparação por SHA-256)."""
    import hashlib
    password = "senha-muito-forte-123"
    salt = os.urandom(16)
    key = vault._derive(password, salt)
    synthetic = b"cti-legado-vault-v1"
    monkeypatch.setattr(vault, "LEGACY_VERIFIER_SHA256", hashlib.sha256(synthetic).hexdigest())
    legacy = Fernet(key).encrypt(synthetic)
    with vault._connect() as conn:
        conn.execute("INSERT INTO vault_meta(id,salt,verifier,created_at) VALUES (1,?,?,?)", (salt, legacy, "x"))
        conn.commit()
    token = vault.login(password)
    vault.set_secret(token, "VT_API_KEY", "secret-value-123")
    assert vault.get_secret(token, "VT_API_KEY") == "secret-value-123"
    assert vault.is_unlocked()


def test_new_vault_uses_generic_verifier():
    vault.initialize("senha-muito-forte-123")
    with sqlite3.connect(settings().db_path) as conn:
        salt, verifier = conn.execute("SELECT salt, verifier FROM vault_meta").fetchone()
    key = vault._derive("senha-muito-forte-123", bytes(salt))
    assert Fernet(key).decrypt(bytes(verifier)) == vault.VERIFIER


def test_legacy_db_migration(tmp_path):
    legacy = tmp_path / "cti_antigo.db"
    legacy.write_bytes(b"x")
    target = tmp_path / "cti.db"
    assert _migrate_legacy_db(target) == target
    assert target.exists() and not legacy.exists()


def test_migration_skips_when_ambiguous(tmp_path):
    (tmp_path / "cti_a.db").write_bytes(b"x"); (tmp_path / "cti_b.db").write_bytes(b"y")
    target = tmp_path / "cti.db"
    _migrate_legacy_db(target)
    assert not target.exists()


def test_no_brand_left_in_project():
    import hashlib
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    # Só os SHA-256 dos termos proibidos (9 e 10 caracteres, minúsculos) ficam no projeto.
    banned = {9: "43dceb24b59ff3fb6480d8a9fd2b288f2d1aac920ac5b168138ca30ca56c7dc5", 10: "101b03abfd652968cadd72274792bc7beb89f891dcce07579806f4c775a57a4b"}
    for path in root.rglob("*"):
        if path.is_file() and path.suffix in {".py", ".md", ".ps1", ".sh", ".cmd", ".txt", ".example", ".html", ".yml", ".json"} and ".venv" not in path.parts:
            text = path.read_text(encoding="utf-8", errors="ignore").lower()
            for i in [m.start() for m in __import__("re").finditer("m", text)]:
                for n, digest in banned.items():
                    assert hashlib.sha256(text[i:i + n].encode()).hexdigest() != digest, path