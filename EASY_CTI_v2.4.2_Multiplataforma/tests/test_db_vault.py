import sqlite3
import pytest
from cti import db, vault

def test_db_roundtrip():
    ident=db.save_investigation("example.com","domain",10,"baixo","ok",{"x":1})
    item=db.get_investigation(ident)
    assert item["indicator"]=="example.com" and item["evidence"]=={"x":1}

def test_list_limit():
    for i in range(3): db.save_investigation(str(i),"domain",0,"baixo","x",{})
    assert len(db.list_investigations(2))==2

def test_agent_message_role():
    with pytest.raises(ValueError): db.save_agent_message("bad","x")

def test_vault_init_login_encrypts():
    token=vault.initialize("senha-muito-forte-123")
    vault.set_secret(token,"VT_API_KEY","secret-value-123")
    status=vault.list_status(token)
    assert next(x for x in status if x["name"]=="VT_API_KEY")["masked"]=="••••••••"
    with sqlite3.connect(db.settings().db_path) as conn:
        raw=conn.execute("select encrypted_value from secrets_vault where name='VT_API_KEY'").fetchone()[0]
    assert b"secret-value-123" not in bytes(raw)

def test_vault_relogin():
    vault.initialize("senha-muito-forte-123")
    token=vault.login("senha-muito-forte-123")
    assert len(vault.list_status(token))>=6

def test_vault_bad_password():
    vault.initialize("senha-muito-forte-123")
    with pytest.raises(PermissionError): vault.login("senha-errada-456")

def test_vault_password_policy():
    with pytest.raises(ValueError): vault.initialize("short")

def test_vault_allowlist():
    token=vault.initialize("senha-muito-forte-123")
    with pytest.raises(ValueError): vault.set_secret(token,"UNKNOWN","secret-value-123")

def test_vault_delete():
    token=vault.initialize("senha-muito-forte-123"); vault.set_secret(token,"OTX_API_KEY","secret-value-123")
    vault.delete_secret(token,"OTX_API_KEY")
    assert vault.get_secret(token,"OTX_API_KEY")==""

def test_logout_invalidates():
    token=vault.initialize("senha-muito-forte-123"); vault.logout(token)
    with pytest.raises(PermissionError): vault.list_status(token)
