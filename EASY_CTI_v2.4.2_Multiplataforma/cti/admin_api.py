from __future__ import annotations

import time
import requests
from fastapi import APIRouter, Header, HTTPException, Request
from pydantic import BaseModel, SecretStr
from . import auth, vault
from .normalization import normalize
from .integrations.connectors import VirusTotal, AbuseIPDB, OTX, URLScan, HybridAnalysis, MalwareBazaar, NVD

router = APIRouter(prefix="/api/admin", tags=["admin"])
_failures: dict[str, list[float]] = {}


class PasswordBody(BaseModel):
    password: SecretStr


class SecretBody(BaseModel):
    value: SecretStr


def _client(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _limit(client: str) -> None:
    now = time.time(); values = [t for t in _failures.get(client, []) if now - t < 300]
    _failures[client] = values
    if len(values) >= 5: raise HTTPException(429, "Muitas tentativas. Aguarde cinco minutos.")


def _token(value: str | None) -> str:
    if not value: raise HTTPException(401, "Sessão administrativa necessária")
    return value


@router.get("/vault/status")
def status():
    return {"initialized": vault.is_initialized(), "storage": "encrypted", "session_ttl_seconds": vault.SESSION_TTL}


@router.post("/vault/initialize")
def initialize(body: PasswordBody, request: Request):
    client = _client(request); _limit(client)
    password = body.password.get_secret_value()
    user = getattr(request.state, "user", None) or {}
    if user.get("id") and auth.password_matches(user["id"], password):  # v2.4.1: cofre com senha própria, nunca a do login
        vault.audit("initialize", None, "failure", client)
        raise HTTPException(400, "A senha do cofre precisa ser diferente da senha de login.")
    try:
        token = vault.initialize(password)
        vault.audit("initialize", None, "success", client)
        return {"status": "initialized", "admin_token": token, "expires_in": vault.SESSION_TTL}
    except ValueError as exc:
        _failures.setdefault(client, []).append(time.time()); vault.audit("initialize", None, "failure", client)
        raise HTTPException(400, str(exc)) from exc


@router.post("/login")
def login(body: PasswordBody, request: Request):
    client = _client(request); _limit(client)
    try:
        token = vault.login(body.password.get_secret_value())
        _failures.pop(client, None); vault.audit("login", None, "success", client)
        return {"status": "authenticated", "admin_token": token, "expires_in": vault.SESSION_TTL}
    except (ValueError, PermissionError) as exc:
        _failures.setdefault(client, []).append(time.time()); vault.audit("login", None, "failure", client)
        raise HTTPException(401, "Credenciais administrativas inválidas") from exc


@router.post("/logout")
def logout(x_admin_token: str | None = Header(default=None, alias="X-Admin-Token")):
    vault.logout(_token(x_admin_token)); return {"status": "logged_out"}


@router.get("/secrets")
def list_secrets(x_admin_token: str | None = Header(default=None, alias="X-Admin-Token")):
    try: return vault.list_status(_token(x_admin_token))
    except PermissionError as exc: raise HTTPException(401, str(exc)) from exc


@router.put("/secrets/{name}")
def put_secret(name: str, body: SecretBody, request: Request, x_admin_token: str | None = Header(default=None, alias="X-Admin-Token")):
    try:
        vault.set_secret(_token(x_admin_token), name, body.value.get_secret_value())
        vault.audit("update", name, "success", _client(request))
        return {"status": "saved", "name": name, "masked": "••••••••"}
    except PermissionError as exc: raise HTTPException(401, str(exc)) from exc
    except ValueError as exc: raise HTTPException(422, str(exc)) from exc


@router.delete("/secrets/{name}")
def remove_secret(name: str, request: Request, x_admin_token: str | None = Header(default=None, alias="X-Admin-Token")):
    try:
        vault.delete_secret(_token(x_admin_token), name); vault.audit("delete", name, "success", _client(request))
        return {"status": "deleted", "name": name}
    except PermissionError as exc: raise HTTPException(401, str(exc)) from exc
    except ValueError as exc: raise HTTPException(422, str(exc)) from exc


_TESTS = {
    "VT_API_KEY": (VirusTotal, "example.com"),
    "HYBRID_ANALYSIS_API_KEY": (HybridAnalysis, "44d88612fea8a8f36de82e1278abb02f"),
    "MALWAREBAZAAR_API_KEY": (MalwareBazaar, "44d88612fea8a8f36de82e1278abb02f"),
    "OTX_API_KEY": (OTX, "example.com"),
    "ABUSEIPDB_API_KEY": (AbuseIPDB, "8.8.8.8"),
    "URLSCAN_API_KEY": (URLScan, "example.com"),
    "NVD_API_KEY": (NVD, "CVE-2024-3094"),
}


@router.post("/secrets/{name}/test")
def test_secret(name: str, request: Request, x_admin_token: str | None = Header(default=None, alias="X-Admin-Token")):
    token = _token(x_admin_token)
    try:
        key = vault.get_secret(token, name)
        if not key: raise ValueError("Chave não configurada")
        if name == "AI_PROVIDER_API_KEY":
            from .config import settings
            cfg = settings()
            if not cfg.ai_base_url: raise ValueError("Configure CTI_AI_BASE_URL antes do teste")
            response = requests.get(f"{cfg.ai_base_url}/models", headers={"Authorization": f"Bearer {key}"}, timeout=cfg.ai_timeout)
            response.raise_for_status()
        elif name in {"YOUTUBE_API_KEY", "BRAVE_SEARCH_API_KEY", "GITHUB_TOKEN"}:
            from .social import test_key
            test_key(name, key)
        elif name == "SPIDERFOOT_CREDENTIALS":
            from . import spiderfoot
            try:
                spiderfoot.ping(credentials=key)
            except (spiderfoot.SpiderFootDisabled, spiderfoot.SpiderFootError, spiderfoot.SpiderFootConflict, LookupError) as exc:
                raise ValueError(str(exc)) from exc
        elif name == "RANSOMWARE_LIVE_API_KEY":
            from . import ransomware_live as rl
            try:
                rl.test_connection(key=key)
            except (rl.RansomwareLiveError, LookupError, PermissionError) as exc:
                raise ValueError(str(exc)) from exc
        elif name == "SHODAN_API_KEY":
            from . import shodan_api
            try:
                shodan_api.test_connection(key=key)
            except (shodan_api.ShodanError, PermissionError) as exc:
                raise ValueError(shodan_api.redact(exc, key)) from None
        elif name in _TESTS:
            connector, sample = _TESTS[name]
            connector(override_key=key).lookup(normalize(sample))
        else:
            raise ValueError("Teste não disponível")
        vault.audit("test", name, "success", _client(request))
        return {"status": "valid", "name": name, "message": "Credencial aceita pelo serviço"}
    except PermissionError as exc: raise HTTPException(401, str(exc)) from exc
    except (ValueError, requests.RequestException) as exc:
        vault.audit("test", name, "failure", _client(request))
        raise HTTPException(400, "Credencial rejeitada, serviço indisponível ou configuração incompleta") from exc
    except Exception as exc:
        vault.audit("test", name, "failure", _client(request))
        raise HTTPException(400, "Não foi possível validar a credencial com segurança") from exc
