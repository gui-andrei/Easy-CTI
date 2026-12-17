from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from fastapi import FastAPI, HTTPException, UploadFile, File, Form, Header, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, Field, SecretStr
from . import __version__
from .config import settings
from .db import init_db, list_investigations, get_investigation, stats as db_stats
from . import vault
from .integrations import CONNECTORS
from .integrations import malwarebazaar as bazaar
from . import news, social, underground, takedown, alerts, external_posture, spiderfoot
from . import auth, ransomware_live, active_findings, nuclei, pdtools
from .knowledge import graph as kgraph, attack as kattack
from .knowledge.migrate import migrate as kb_migrate
from .knowledge.populate import record_sightings
import json
import logging
import requests
from .investigation import investigate
from .correlation import correlate, parse_events
from .normalization import normalize
from .ai import ask
from .admin_api import router as admin_router
from .storage import backend_name as storage_backend_name, is_cluster as storage_is_cluster
from .storage import elasticsearch as es_store
from .storage.es_client import StorageError

cfg = settings()
cfg.validate_network_binding()


log = logging.getLogger("cti.api")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    if not auth.enabled():
        log.warning("ATENÇÃO: CTI_AUTH_ENABLED=false — autenticação DESATIVADA. Use somente em desenvolvimento local.")
    try:
        kb_migrate()  # histórico → base de conhecimento (idempotente, incremental)
    except Exception as exc:  # noqa: BLE001 - a API sobe mesmo se a migração falhar; ela pode ser refeita pela rota
        log.error("Migração da base de conhecimento falhou: %s", type(exc).__name__)
    external_posture.start_scheduler()
    try:
        from .knowledge import inference as _inf
        _inf.start_scheduler()  # v2.4.0: inferência + decaimento agendados (CTI_INFERENCE_INTERVAL_MINUTES; 0 = desligado)
    except Exception as exc:  # noqa: BLE001
        log.error("Agendador de inferência não iniciado: %s", type(exc).__name__)
    try:
        from . import feeds as _feeds
        _feeds.start_scheduler()  # v2.4.0 etapa 3: importação agendada de feeds (só feeds ligados com intervalo > 0)
    except Exception as exc:  # noqa: BLE001
        log.error("Agendador de feeds não iniciado: %s", type(exc).__name__)
    yield


PRODUCT = "EASY CTI"  # v2.4.2: nome exibido (o pacote continua `cti`)
app = FastAPI(title="EASY CTI API", version=__version__, docs_url="/docs", redoc_url=None, lifespan=lifespan)
app.include_router(admin_router)
from .sharing_api import router as sharing_router  # noqa: E402 - v2.4.0 etapa 3: feeds, TAXII, Falcon, Wazuh, fila, avistamentos
app.include_router(sharing_router)
from .pd_api import router as pd_router  # noqa: E402 - v2.4.0 etapa 4: tlsx, uncover, asnmap, vulnx, notify
app.include_router(pd_router)
from .cleanup_api import router as cleanup_router  # noqa: E402 - v2.4.2: limpar pesquisas (admin + CSRF)
app.include_router(cleanup_router)
BASE_VERSION = __version__.split("-")[0]  # ex.: 2.4.0 → arquivos CTI_v2.4.0_*.html
DASHBOARD_HTML = Path(cfg.root) / "docs" / f"CTI_v{BASE_VERSION}_Dashboard_Completo.html"
LOGIN_HTML = Path(cfg.root) / "docs" / f"CTI_v{BASE_VERSION}_Login.html"

# ============================================================================ autenticação (v2.3.0)
PUBLIC_ROUTES = {("GET", "/health"), ("GET", "/favicon.ico"), ("GET", "/favicon.svg"), ("GET", "/login"), ("GET", "/"), ("POST", "/api/auth/login"),
                 ("GET", "/api/auth/bootstrap-status"), ("POST", "/api/auth/bootstrap")}
CSRF_EXEMPT = {"/api/auth/login", "/api/auth/bootstrap"}
ADMIN_PREFIXES = ("/api/admin/", "/api/auth/users", "/api/auth/audit", "/api/cleanup/")
ADMIN_ROUTES = {("POST", "/api/inference/run"), ("POST", "/api/decay/settings"), ("POST", "/api/decay/refresh"),
                ("POST", "/api/storage/test"), ("POST", "/api/storage/init"), ("POST", "/api/storage/migrate"),
                ("POST", "/api/storage/flush"), ("GET", "/api/storage/browse"),
                ("POST", "/api/knowledge/attack/import"), ("POST", "/api/knowledge/migrate"), ("POST", "/api/active/scan"),
                ("POST", "/api/active/settings"), ("GET", "/api/active/audit"), ("POST", "/api/active/nuclei/update-templates")}
ADMIN_OPEN = {("GET", "/api/admin/vault/status")}


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "desconhecido"


ADMIN_WRITE_PREFIXES = ("/api/feeds", "/api/taxii-server/", "/api/falcon/", "/api/wazuh/",
                        "/api/tlsx/", "/api/uncover/", "/api/asnmap/", "/api/vulnx/", "/api/notify/")
ANALYST_PUSH = {"/api/push/propose", "/api/push/dry-run"}


def _needs_admin(method: str, path: str) -> bool:
    if (method, path) in ADMIN_OPEN:
        return False
    if method in ("POST", "PUT", "DELETE") and (path.startswith(ADMIN_WRITE_PREFIXES) or
                                                (path.startswith("/api/push/") and path not in ANALYST_PUSH)):
        return True
    return path.startswith(ADMIN_PREFIXES) or (method, path) in ADMIN_ROUTES or \
        (method == "POST" and path.startswith(("/api/inference/rules/", "/api/ransomware/import/", "/api/active/runs/", "/api/active/scans/",
                                               "/api/active/findings/", "/api/active/tools/")))


SETUP_DETAIL = "Primeiro acesso: nenhum usuário cadastrado. Abra o painel e crie o usuário administrador e a senha."


def _setup_required(path: str) -> Any:
    """v2.4.1: sem nenhum usuário, nada além do assistente de primeiro acesso (/login) fica disponível."""
    if path.startswith("/api/"):
        return JSONResponse({"detail": SETUP_DETAIL, "code": "setup_required", "setup_url": "/login"}, status_code=401)
    return RedirectResponse(url="/login", status_code=303)


def _auth_required(path: str) -> Any:
    if path.startswith("/api/"):
        return JSONResponse({"detail": "Autenticação necessária. Entre novamente.", "code": "auth_required"}, status_code=401)
    return RedirectResponse(url="/login", status_code=303)


@app.middleware("http")
async def auth_guard(request: Request, call_next):
    """Protege /dashboard, /docs e todas as rotas /api/* (exceto as públicas de login e /health)."""
    method, path = request.method.upper(), request.url.path
    if not auth.enabled():
        request.state.user = dict(auth.DEV_USER)
        return await call_next(request)
    if (method, path) in PUBLIC_ROUTES or method in ("OPTIONS", "HEAD"):
        return await call_next(request)
    if path == "/taxii2" or path.startswith("/taxii2/"):
        return await call_next(request)  # servidor TAXII: autenticação própria por token dedicado (cti.taxii_server)
    user = auth.session_user(request.cookies.get(auth.COOKIE))
    if not user:
        return _setup_required(path) if auth.needs_bootstrap() else _auth_required(path)
    if method in ("POST", "PUT", "PATCH", "DELETE") and path not in CSRF_EXEMPT and \
            not auth.check_csrf(user, request.headers.get("x-csrf-token")):
        return JSONResponse({"detail": "Token CSRF ausente ou inválido. Recarregue a página.", "code": "csrf"}, status_code=403)
    if _needs_admin(method, path) and user["role"] != "admin":
        return JSONResponse({"detail": "Permissão de administrador necessária.", "code": "forbidden"}, status_code=403)
    request.state.user = user
    return await call_next(request)


def _current_user(request: Request) -> dict[str, Any]:
    user = getattr(request.state, "user", None)
    if not user:
        raise HTTPException(401, "Autenticação necessária")
    return user


def _set_session_cookie(resp: Any, token: str) -> Any:
    resp.set_cookie(auth.COOKIE, token, max_age=auth.absolute_seconds(), path="/", httponly=True, samesite="strict",
                    secure=auth.cookie_secure())
    return resp


class LoginBody(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: SecretStr


class BootstrapBody(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: SecretStr


class NewUserBody(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: SecretStr
    role: str = Field(default="analista", pattern="^(admin|analista)$")


class UserStateBody(BaseModel):
    active: bool


class PasswordResetBody(BaseModel):
    password: SecretStr


class PasswordChangeBody(BaseModel):
    current_password: SecretStr
    new_password: SecretStr


def _login_response(result: dict[str, Any]) -> Any:
    body = {"user": auth.public_user(result["user"]), "csrf_token": result["csrf_token"], "expires_at": result["expires_at"],
            "idle_seconds": result["idle_seconds"]}
    return _set_session_cookie(JSONResponse(body), result["token"])


@app.get("/login", include_in_schema=False)
def login_page(request: Request):
    """Tela de login (HTML próprio, sem recursos externos)."""
    if auth.enabled() and auth.session_user(request.cookies.get(auth.COOKIE), touch=False):
        return RedirectResponse(url="/dashboard", status_code=303)
    if not auth.enabled():
        return RedirectResponse(url="/dashboard", status_code=303)
    if not LOGIN_HTML.is_file():
        raise HTTPException(404, "Tela de login não encontrada")
    page = LOGIN_HTML.read_text(encoding="utf-8")
    if auth.needs_bootstrap():  # v2.4.1: abre direto no assistente de primeiro acesso (sem formulário de login)
        page = page.replace("<body>", '<body data-setup="1">', 1)
    response = Response(content=page, media_type="text/html; charset=utf-8")
    response.headers.update({"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                             "X-Frame-Options": "DENY",
                             "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                                                        "connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; "
                                                        "frame-ancestors 'none'"})
    return response


@app.get("/api/auth/bootstrap-status")
def auth_bootstrap_status():
    return {"needs_bootstrap": auth.enabled() and auth.needs_bootstrap(), "auth_enabled": auth.enabled(), "version": __version__,
            "password_min_length": auth.MIN_PASSWORD}


@app.post("/api/auth/bootstrap")
def auth_bootstrap(body: BootstrapBody, request: Request):
    """Cria o primeiro administrador (somente quando não existe nenhum usuário) e já abre a sessão."""
    if not auth.enabled():
        raise HTTPException(409, "Autenticação desativada (CTI_AUTH_ENABLED=false).")
    password = body.password.get_secret_value()
    ip = _client_ip(request)
    if not auth.needs_bootstrap():
        auth.audit("bootstrap", body.username, ip, "refused", "já existem usuários")
        raise HTTPException(409, "O administrador inicial já foi criado. Entre com usuário e senha.")
    wait = auth.bootstrap_throttle(ip)
    if wait:
        return JSONResponse({"detail": "Muitas tentativas de criar o administrador. Aguarde e tente novamente.", "code": "locked",
                             "retry_after": wait}, status_code=429, headers={"Retry-After": str(wait)})
    try:
        auth.bootstrap(body.username, password, ip, via="painel (assistente de primeiro acesso)")
        result = auth.login(body.username, password, _client_ip(request), request.headers.get("user-agent", ""))
    except PermissionError as exc:
        raise HTTPException(409, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return _login_response(result)


@app.post("/api/auth/login")
def auth_login(body: LoginBody, request: Request):
    if not auth.enabled():
        raise HTTPException(409, "Autenticação desativada (CTI_AUTH_ENABLED=false).")
    try:
        result = auth.login(body.username, body.password.get_secret_value(), _client_ip(request), request.headers.get("user-agent", ""))
    except auth.Locked as exc:
        return JSONResponse({"detail": str(exc), "retry_after": exc.retry_after, "code": "locked"}, status_code=429,
                            headers={"Retry-After": str(exc.retry_after)})
    except auth.AuthFailed:
        return JSONResponse({"detail": auth.GENERIC_ERROR, "code": "invalid_credentials"}, status_code=401)
    return _login_response(result)


@app.post("/api/auth/logout")
def auth_logout(request: Request):
    user = _current_user(request)
    auth.logout(request.cookies.get(auth.COOKIE), user.get("username"), _client_ip(request))
    resp = JSONResponse({"status": "logged_out"})
    resp.delete_cookie(auth.COOKIE, path="/")
    return resp


@app.get("/api/auth/me")
def auth_me(request: Request):
    user = _current_user(request)
    return {"user": auth.public_user(user), "role": user.get("role"), "csrf_token": user.get("csrf_token"),
            "auth_enabled": auth.enabled(), "idle_seconds": auth.idle_seconds(),
            "warning": None if auth.enabled() else "Autenticação DESATIVADA (CTI_AUTH_ENABLED=false): use somente em desenvolvimento local."}


@app.post("/api/auth/password")
def auth_change_password(body: PasswordChangeBody, request: Request):
    user = _current_user(request)
    if user.get("auth_disabled"):
        raise HTTPException(409, "Autenticação desativada.")
    try:
        auth.change_password(user, body.current_password.get_secret_value(), body.new_password.get_secret_value(),
                             request.cookies.get(auth.COOKIE), _client_ip(request))
    except auth.AuthFailed as exc:
        raise HTTPException(400, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return {"status": "changed", "message": "Senha alterada. As outras sessões deste usuário foram encerradas."}


@app.get("/api/auth/users")
def auth_users(request: Request):
    _current_user(request)
    return {"users": auth.list_users(), "roles": list(auth.ROLES), "password_min_length": auth.MIN_PASSWORD}


@app.post("/api/auth/users")
def auth_create_user(body: NewUserBody, request: Request):
    user = _current_user(request)
    try:
        return auth.create_user(body.username, body.password.get_secret_value(), body.role, user.get("username"), _client_ip(request))
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/api/auth/users/{user_id}/active")
def auth_user_active(user_id: int, body: UserStateBody, request: Request):
    user = _current_user(request)
    try:
        return auth.set_active(user_id, body.active, user, _client_ip(request))
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/api/auth/users/{user_id}/password")
def auth_user_reset(user_id: int, body: PasswordResetBody, request: Request):
    user = _current_user(request)
    try:
        return auth.reset_password(user_id, body.password.get_secret_value(), user, _client_ip(request))
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.get("/api/auth/audit")
def auth_audit(limit: int = 200):
    return {"events": auth.list_audit(limit)}
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MITRE_ATTACK_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"


class IOCRequest(BaseModel):
    indicator: str = Field(min_length=1, max_length=4096)


class CorrelationRequest(BaseModel):
    indicators: list[str] = Field(min_length=1, max_length=5000)
    events: list[dict[str, Any]] = Field(max_length=20000)


class NewsRequest(BaseModel):
    term: str = Field(min_length=3, max_length=120)
    days: int = Field(default=7, ge=1, le=90)
    sources: list[str] | None = None
    only_mentions: bool = True


class NewsTerm(BaseModel):
    term: str = Field(min_length=3, max_length=120)
    days: int = Field(default=7, ge=1, le=90)
    collect_now: bool = False


class SocialRequest(BaseModel):
    term: str = Field(min_length=3, max_length=120)
    days: int = Field(default=7, ge=1, le=90)
    sources: list[str] | None = None


class OfficialProfile(BaseModel):
    term: str = Field(min_length=3, max_length=120)
    value: str = Field(min_length=2, max_length=300)


class UndergroundRequest(BaseModel):
    term: str = Field(min_length=3, max_length=120)
    days: int = Field(default=30, ge=1, le=365)
    sources: list[str] | None = None


class NameItem(BaseModel):
    name: str = Field(min_length=2, max_length=200)


class TakedownCase(BaseModel):
    term: str = Field(min_length=3, max_length=120)
    target: str = Field(min_length=3, max_length=500)
    kind: str = "site"
    platform: str = Field(default="", max_length=80)
    severity: str = "médio"
    evidence: list[str] = Field(default_factory=list, max_length=30)
    first_seen: str | None = None
    source_id: str | None = None


class TakedownStatus(BaseModel):
    status: str
    note: str = Field(default="", max_length=2000)


class TakedownTemplate(BaseModel):
    name: str = Field(min_length=3, max_length=100)
    subject: str = Field(min_length=1, max_length=300)
    body: str = Field(min_length=10, max_length=20000)
    lang: str = "pt"
    kind: str = "site"
    id: int | None = None
    platform: str | None = Field(default=None, max_length=60)


class NewsFeed(BaseModel):
    url: str = Field(min_length=10, max_length=2000)
    name: str = Field(default="", max_length=80)
    test: bool = True


class AgentRequest(BaseModel):
    question: str = Field(min_length=1, max_length=4000)
    investigation_id: int | None = Field(default=None, ge=1)


class PostureRequest(BaseModel):
    domain: str = Field(min_length=4, max_length=253)
    provider: str = Field(default="local", pattern="^local$")
    save_target: bool = True


class PostureTarget(BaseModel):
    domain: str = Field(min_length=4, max_length=253)
    provider: str = Field(default="local", pattern="^local$")


class SpiderFootScanRequest(BaseModel):
    target: str = Field(min_length=4, max_length=253)
    profile: str = Field(default="passivo", pattern="^(passivo|ativo)$")
    name: str | None = Field(default=None, max_length=100)
    term: str | None = Field(default=None, min_length=3, max_length=120)
    modules: list[str] | None = Field(default=None, max_length=60)
    confirm_active: bool = False
    confirm_target: str | None = Field(default=None, max_length=253)


class SpiderFootScope(BaseModel):
    domain: str = Field(min_length=4, max_length=253)
    note: str = Field(default="", max_length=300)
    responsible: str = Field(default="", max_length=120)
    reference: str = Field(default="", max_length=200)
    valid_until: str | None = Field(default=None, max_length=10)
    confirm_large: bool = False
    confirm_large_again: bool = False


class ScopeAuthorization(BaseModel):
    domain: str = Field(min_length=4, max_length=253)
    responsible: str = Field(min_length=3, max_length=120)
    reference: str = Field(min_length=3, max_length=200)
    valid_until: str = Field(min_length=10, max_length=10)
    note: str | None = Field(default=None, max_length=300)


class SpiderFootImport(BaseModel):
    term: str | None = Field(default=None, min_length=3, max_length=120)
    partial: bool = False


@app.get("/health")
def health():
    return {
        "status": "ok", "product": PRODUCT, "version": __version__, "external_lookups": cfg.external_lookups,
        "auth": "ativa" if auth.enabled() else "desativada", "storage": storage_backend_name(),
        "ai_mode": "external" if cfg.ai_external_enabled and cfg.ai_mode == "openai_compatible" else "local",
        "dashboard": "/dashboard", "api_docs": "/docs",
    }


@app.get("/", include_in_schema=False)
def root():
    """Abre a interface principal sem exigir que o usuário memorize a rota (sem usuários: assistente de primeiro acesso)."""
    if auth.enabled() and auth.needs_bootstrap():
        return RedirectResponse(url="/login", status_code=303)
    return RedirectResponse(url="/dashboard", status_code=307)


BRAND_DIR = Path(cfg.root) / "docs" / "brand"


@app.get("/favicon.ico", include_in_schema=False)
def favicon_ico():
    """v2.4.2: ícone EASY CTI (público, sem dados)."""
    f = BRAND_DIR / "favicon.ico"
    if not f.is_file():
        raise HTTPException(404, "Ícone não encontrado")
    resp = FileResponse(f, media_type="image/x-icon")
    resp.headers["Cache-Control"] = "public, max-age=86400"
    return resp


@app.get("/favicon.svg", include_in_schema=False)
def favicon_svg():
    f = BRAND_DIR / "favicon.svg"
    if not f.is_file():
        raise HTTPException(404, "Ícone não encontrado")
    resp = FileResponse(f, media_type="image/svg+xml")
    resp.headers["Cache-Control"] = "public, max-age=86400"
    return resp


@app.get("/dashboard", include_in_schema=False)
@app.get("/dashboard/", include_in_schema=False)
def html_dashboard():
    """Entrega o dashboard HTML pela própria API para manter as chamadas same-origin."""
    if not DASHBOARD_HTML.is_file():
        raise HTTPException(404, "Dashboard HTML não encontrado")
    response = FileResponse(DASHBOARD_HTML, media_type="text/html; charset=utf-8")
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    return response


def _public_feed(url: str) -> Any:
    if not cfg.external_lookups:
        raise HTTPException(409, "Consultas externas desativadas. Defina CTI_EXTERNAL_LOOKUPS=true.")
    try:
        response = requests.get(url, timeout=max(30, cfg.request_timeout), headers={"User-Agent": f"CTI/{__version__}"})
        response.raise_for_status()
        return response.json()
    except requests.RequestException as exc:
        code = getattr(getattr(exc, "response", None), "status_code", None)
        raise HTTPException(502, f"Falha ao consultar feed público{f' (HTTP {code})' if code else ''}") from exc
    except ValueError as exc:
        raise HTTPException(502, "Feed público retornou JSON inválido") from exc


@app.get("/api/kev")
def kev_catalog(limit: int = 2000):
    """Catálogo CISA KEV normalizado para o dashboard HTML."""
    data = _public_feed(CISA_KEV_URL)
    rows = data.get("vulnerabilities", []) if isinstance(data, dict) else []
    return {"catalog_version": data.get("catalogVersion") if isinstance(data, dict) else None,
            "date_released": data.get("dateReleased") if isinstance(data, dict) else None,
            "count": min(len(rows), max(1, min(5000, limit))),
            "vulnerabilities": rows[:max(1, min(5000, limit))]}


@app.get("/api/mitre")
def mitre_catalog(limit: int = 5000):
    """Técnicas Enterprise ATT&CK normalizadas para consumo pelo dashboard HTML."""
    data = _public_feed(MITRE_ATTACK_URL)
    rows = []
    for obj in (data.get("objects", []) if isinstance(data, dict) else []):
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        external_id = next((r.get("external_id") for r in obj.get("external_references", [])
                            if r.get("source_name") == "mitre-attack"), None)
        if not external_id:
            continue
        rows.append({"id": external_id, "name": obj.get("name"),
                     "tactics": [p.get("phase_name", "").replace("-", " ").title()
                                 for p in obj.get("kill_chain_phases", [])],
                     "platforms": obj.get("x_mitre_platforms", []),
                     "subtechnique": "." in external_id,
                     "url": f"https://attack.mitre.org/techniques/{external_id.replace('.', '/')}/"})
    rows.sort(key=lambda item: item["id"])
    cap = max(1, min(5000, limit))
    return {"count": min(len(rows), cap), "techniques": rows[:cap]}


@app.post("/api/ioc/analyze")
def analyze(body: IOCRequest):
    try:
        return investigate(body.indicator)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/api/correlate")
def correlate_json(body: CorrelationRequest):
    try:
        matches = correlate(body.indicators, body.events)
        return {"matches": matches, "count": len(matches), "knowledge": _sightings(matches)}
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/api/correlate/upload")
async def correlate_upload(indicators: str = Form(...), file: UploadFile = File(...)):
    content = await file.read((cfg.max_upload_mb * 1024 * 1024) + 1)
    try:
        events = parse_events(file.filename or "events.json", content, cfg.max_upload_mb * 1024 * 1024)
        values, ignored = [], []
        for line in (l.strip() for l in indicators.splitlines()):
            if not line:
                continue
            try:
                normalize(line); values.append(line)
            except ValueError:
                ignored.append(line[:200])
        if not values:
            raise ValueError("Nenhum IOC válido informado")
        matches = correlate(values, events)
        return {"matches": matches, "count": len(matches), "events": len(events), "ignored": ignored[:100],
                "knowledge": _sightings(matches)}
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(422, str(exc)) from exc


def _sightings(matches: list[dict[str, Any]]) -> dict[str, Any]:
    """IOC visto no ambiente → sighting STIX na base de conhecimento (nunca derruba a correlação)."""
    try:
        return record_sightings(matches)
    except Exception as exc:  # noqa: BLE001
        return {"sightings": 0, "error": type(exc).__name__}


@app.post("/api/agent/chat")
def agent_chat(body: AgentRequest):
    try:
        return ask(body.question, body.investigation_id)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except Exception as exc:
        raise HTTPException(502, f"Falha no provedor de IA: {type(exc).__name__}") from exc


@app.get("/api/investigations")
def history(limit: int = 100):
    return list_investigations(limit)


@app.get("/api/investigations/{investigation_id}")
def history_item(investigation_id: int):
    item = get_investigation(investigation_id)
    if not item:
        raise HTTPException(404, "Investigação não encontrada")
    return item


@app.get("/api/stats")
def stats(days: int = 30):
    return db_stats(days)


@app.get("/api/sources")
def sources():
    """Estado das fontes: nunca retorna valores de chaves, apenas se estão disponíveis."""
    unlocked = vault.is_unlocked()
    items = []
    for connector in CONNECTORS:
        secret = connector.secret_name
        configured = bool(vault.get_runtime_secret(secret)) if (secret and unlocked) else None
        items.append({"name": connector.name, "secret_name": secret, "key_required": bool(secret and connector.key_required),
                      "supported": sorted(connector.supported),
                      "configured": True if not (secret and connector.key_required) else configured})
    return {"external_lookups": cfg.external_lookups, "vault_initialized": vault.is_initialized(),
            "vault_unlocked": unlocked, "sources": items}


def _bazaar_call(fn, *args):
    try:
        return fn(*args)
    except PermissionError as exc:
        raise HTTPException(409, str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(423, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except requests.RequestException as exc:
        code = getattr(getattr(exc, "response", None), "status_code", None)
        raise HTTPException(502, f"Falha ao consultar o MalwareBazaar{f' (HTTP {code})' if code else ''}") from exc


@app.get("/api/malwarebazaar/recent")
def mb_recent(selector: str = "time"):
    """Amostras recentes do MalwareBazaar (somente metadados)."""
    return _bazaar_call(bazaar.recent, selector)


@app.get("/api/malwarebazaar/search")
def mb_search(kind: str, value: str, limit: int = 100):
    """Busca no MalwareBazaar por tag, família (signature) ou tipo de arquivo."""
    return _bazaar_call(bazaar.search, kind, value, limit)


# ============================================================================ monitoramento de marca
def _news_call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except PermissionError as exc:
        raise HTTPException(409, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/api/news/search")
def news_search(body: NewsRequest):
    """Busca menções ao termo em feeds de notícia (Google Notícias, Bing Notícias, GDELT e feeds extras)."""
    return _news_call(news.collect, body.term, body.days, body.sources, body.only_mentions)


@app.get("/api/news/terms")
def news_terms():
    return {"terms": news.list_terms(), "sources": news.SOURCES, "custom_feeds": len(news.custom_feeds())}


@app.post("/api/news/terms")
def news_add_term(body: NewsTerm):
    """Adiciona o nome ao monitoramento e, se pedido, já faz a primeira coleta."""
    saved = _news_call(news.add_term, body.term, body.days)
    if body.collect_now:
        saved["result"] = _news_call(news.collect, saved["term"], body.days)
        saved["social"] = _news_call(social.collect, saved["term"], body.days)
    return saved


@app.post("/api/news/terms/collect")
def news_collect_term(body: NewsTerm):
    """Coleta um único termo monitorado."""
    return _news_call(news.collect, body.term, body.days)


@app.get("/api/news/feeds")
def news_feeds():
    return {"feeds": news.list_feeds(), "active": news.custom_feeds()}


@app.post("/api/news/feeds")
def news_add_feed(body: NewsFeed):
    if body.test:
        check = _news_call(news.test_feed, body.url)
        if not check["ok"]:
            raise HTTPException(422, f"Feed não adicionado: {check['error']}")
    return _news_call(news.add_feed, body.url, body.name)


@app.delete("/api/news/feeds")
def news_remove_feed(url: str):
    return news.remove_feed(url)


@app.delete("/api/news/terms")
def news_remove_term(term: str, purge: bool = False):
    return news.remove_term(term, purge)


@app.post("/api/news/watchlist/run")
def news_run_watchlist():
    return _news_call(news.run_watchlist)


@app.get("/api/news/history")
def news_history(term: str | None = None, severity: str | None = None, limit: int = 500):
    return {"articles": news.history(term, severity, limit)}


# ============================================================================ redes sociais e páginas novas
@app.post("/api/social/search")
def social_search(body: SocialRequest):
    """Perfis/páginas com o nome, publicações que o citam e sites novos com o nome no domínio."""
    return _news_call(social.collect, body.term, body.days, body.sources)


@app.get("/api/social/sources")
def social_sources():
    return {"sources": social.configured_sources(), "vault_unlocked": vault.is_unlocked()}


@app.get("/api/social/history")
def social_history(term: str | None = None, kind: str | None = None, limit: int = 1000):
    return {"items": social.history(term, kind, limit)}


@app.get("/api/social/official")
def social_official(term: str | None = None):
    return {"official": social.list_official(term)}


@app.post("/api/social/official")
def social_add_official(body: OfficialProfile):
    return _news_call(social.add_official, body.term, body.value)


@app.delete("/api/social/official")
def social_remove_official(term: str, value: str):
    return social.remove_official(term, value)


# ============================================================================ vazamentos, ransomware, Telegram, paste e vulnerabilidades
@app.post("/api/underground/search")
def ug_search(body: UndergroundRequest):
    """Vítimas de ransomware, canais do Telegram, paste sites, código público e vazamentos conhecidos."""
    return _news_call(underground.collect, body.term, body.days, body.sources)


@app.get("/api/underground/sources")
def ug_sources():
    return {"sources": underground.configured_sources()}


@app.get("/api/underground/history")
def ug_history(term: str | None = None, source: str | None = None, limit: int = 1000):
    return {"items": underground.history(term, source, limit)}


@app.get("/api/underground/channels")
def ug_channels():
    return {"channels": underground.list_channels()}


@app.post("/api/underground/channels")
def ug_add_channel(body: NameItem):
    return _news_call(underground.add_channel, body.name)


@app.delete("/api/underground/channels")
def ug_remove_channel(name: str):
    return underground.remove("tg_channels", name)


@app.get("/api/underground/tech")
def ug_tech():
    return {"technologies": underground.list_tech()}


@app.post("/api/underground/tech")
def ug_add_tech(body: NameItem):
    return _news_call(underground.add_tech, body.name)


@app.delete("/api/underground/tech")
def ug_remove_tech(name: str):
    return underground.remove("tech_watch", name)


@app.get("/api/underground/vulns")
def ug_vulns(days: int = 30):
    """CVEs recentes das tecnologias monitoradas, com CISA KEV e EPSS."""
    return _news_call(underground.vulns, days)


# ============================================================================ takedown
def _td_call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(409, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.get("/api/takedown/cases")
def td_cases(status: str | None = None, term: str | None = None):
    return {"cases": takedown.list_cases(status, term), "statuses": takedown.STATUSES, "kinds": takedown.KINDS}


@app.post("/api/takedown/cases")
def td_create(body: TakedownCase):
    """Abre um caso de takedown e busca registrador, hospedagem e e-mails de abuso (RDAP)."""
    return _td_call(takedown.create_case, body.term, body.target, body.kind, body.platform, body.severity,
                    body.evidence, body.first_seen, body.source_id)


@app.get("/api/takedown/cases/{case_id}")
def td_case(case_id: int):
    return _td_call(takedown.get_case, case_id)


@app.post("/api/takedown/cases/{case_id}/status")
def td_status(case_id: int, body: TakedownStatus):
    return _td_call(takedown.update_status, case_id, body.status, body.note)


@app.post("/api/takedown/cases/{case_id}/recheck")
def td_recheck(case_id: int):
    return _td_call(takedown.recheck, case_id)


@app.get("/api/takedown/cases/{case_id}/email")
def td_email(case_id: int, template_id: int):
    """Gera o e-mail de denúncia a partir de um template (o envio é feito pelo analista)."""
    return _td_call(takedown.render_email, case_id, template_id)


@app.get("/api/takedown/templates")
def td_templates():
    return {"templates": takedown.list_templates(), "variables": takedown.VARIABLES, "kinds": takedown.KINDS,
            "settings_keys": list(takedown.SETTING_KEYS)}


@app.post("/api/takedown/templates")
def td_save_template(body: TakedownTemplate):
    return _td_call(takedown.save_template, body.name, body.subject, body.body, body.lang, body.kind, body.id, body.platform)


@app.delete("/api/takedown/templates/{template_id}")
def td_delete_template(template_id: int):
    return takedown.delete_template(template_id)


@app.get("/api/takedown/settings")
def td_settings():
    return takedown.get_settings()


@app.post("/api/takedown/settings")
def td_save_settings(body: dict[str, Any]):
    return _td_call(takedown.save_settings, body)


# ============================================================================ alertas oficiais e contexto da internet
@app.get("/api/alerts")
def alerts_feed(sources: str | None = None):
    """Alertas de CERT.br, CTIR Gov, CISC, CERT-EU e CVEs críticos do cve.now."""
    return _news_call(alerts.fetch_alerts, [x for x in (sources or "").split(",") if x] or None)


@app.get("/api/alerts/sources")
def alerts_sources():
    return {"sources": {k: {"label": v["label"], "url": alerts.source_url(k)} for k, v in alerts.ALERT_SOURCES.items()}}


@app.get("/api/internet")
def internet(country: str = "BR", days: int = 7):
    """Quedas de internet (IODA) e quedas/ataques (Cloudflare Radar) por país."""
    return _news_call(alerts.internet_context, country, days)


# ============================================================================ postura de segurança externa
def _posture_call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except PermissionError as exc:
        raise HTTPException(409, str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(423, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except requests.RequestException as exc:
        code = getattr(getattr(exc, "response", None), "status_code", None)
        raise HTTPException(502, f"Falha na consulta externa{f' (HTTP {code})' if code else ''}") from exc
    except RuntimeError as exc:
        raise HTTPException(502, str(exc)) from exc


@app.get("/api/posture/status")
def posture_status():
    return external_posture.status()


@app.get("/api/posture/targets")
def posture_targets():
    return {"targets": external_posture.list_targets()}


@app.post("/api/posture/targets")
def posture_add_target(body: PostureTarget):
    return _posture_call(external_posture.add_target, body.domain, body.provider)


@app.delete("/api/posture/targets/{domain}")
def posture_remove_target(domain: str):
    return _posture_call(external_posture.remove_target, domain)


@app.post("/api/posture/scan")
def posture_scan(body: PostureRequest):
    """Descoberta passiva, DNS/TLS, CVEs indexadas e score de 0 a 100."""
    return _posture_call(external_posture.scan_domain, body.domain, body.provider, body.save_target)


@app.post("/api/posture/watchlist/run")
def posture_watchlist_run():
    return _posture_call(external_posture.run_watchlist)


@app.get("/api/posture/latest/{domain}")
def posture_latest(domain: str):
    result = _posture_call(external_posture.latest, domain)
    if not result:
        raise HTTPException(404, "Domínio ainda não analisado")
    if active_findings.get_settings()["include_in_score"] and isinstance(result, dict) and isinstance(result.get("score"), (int, float)):
        adj = active_findings.score_adjustment(domain)
        result = {**result, "active_adjustment": adj, "score_with_active": max(0, result["score"] - adj["deduction"])}
    from . import tlsx_posture  # v2.4.0: contribuição opcional da postura TLS (tlsx), desligada por padrão
    if tlsx_posture.get_settings()["include_in_score"] and isinstance(result, dict) and isinstance(result.get("score"), (int, float)):
        tadj = tlsx_posture.score_adjustment(domain)
        base = result.get("score_with_active", result["score"])
        result = {**result, "tls_adjustment": tadj, "score_with_tls": max(0, base - tadj["deduction"])}
    return result


@app.get("/api/posture/history")
def posture_history(domain: str | None = None, days: int = 90, limit: int = 500):
    return {"history": _posture_call(external_posture.history, domain, days, limit)}


@app.get("/api/posture/scans/{scan_id}/assets")
def posture_assets(scan_id: int):
    return {"assets": external_posture.assets(scan_id)}


@app.get("/api/posture/scans/{scan_id}/findings")
def posture_findings(scan_id: int):
    return {"findings": external_posture.findings(scan_id)}


# ============================================================================ SpiderFoot (instância externa)
def _sf_call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except spiderfoot.SpiderFootForbidden as exc:
        raise HTTPException(403, str(exc)) from exc
    except (spiderfoot.SpiderFootDisabled, spiderfoot.SpiderFootConflict) as exc:
        raise HTTPException(409, str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except spiderfoot.SpiderFootRejected as exc:
        raise HTTPException(400, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except spiderfoot.SpiderFootError as exc:
        raise HTTPException(502, str(exc)) from exc


def _sf_admin(token: str | None, request: Request | None = None) -> None:
    """Confirmação de administrador: papel admin (login) + sessão do cofre (X-Admin-Token)."""
    if not token or not vault.check_session(token):
        raise HTTPException(401, "Sessão administrativa necessária para alterar o escopo autorizado")
    user = getattr(getattr(request, "state", None), "user", None) if request is not None else None
    if auth.enabled() and user and user.get("role") != "admin":
        raise HTTPException(403, "Somente usuários com papel admin.")


def _admin_ok(request: Request, token: str | None) -> bool:
    user = getattr(request.state, "user", None) or {}
    role_ok = (not auth.enabled()) or user.get("role") == "admin"
    return bool(token) and vault.check_session(token) and role_ok


def _actor(request: Request) -> str | None:
    return (getattr(request.state, "user", None) or {}).get("username")


@app.get("/api/spiderfoot/status")
def sf_status(check: bool = False):
    """Estado do conector SpiderFoot (com check=true faz uma sonda rápida e mostra "SpiderFoot não encontrado")."""
    return spiderfoot.status(check)


@app.post("/api/spiderfoot/test")
def sf_test():
    """Testa a conexão com o SpiderFoot (/ping)."""
    return _sf_call(spiderfoot.ping)


@app.get("/api/spiderfoot/scope")
def sf_scope():
    return {"scope": spiderfoot.list_scope()}


@app.post("/api/spiderfoot/scope")
def sf_add_scope(body: SpiderFootScope, request: Request, x_admin_token: str | None = Header(default=None, alias="X-Admin-Token")):
    """Inclui domínio, IP ou CIDR no escopo autorizado, com comprovação de autorização (exige administrador)."""
    _sf_admin(x_admin_token, request)
    return _sf_call(spiderfoot.add_scope, body.domain, body.note, body.responsible, body.reference, body.valid_until,
                    body.confirm_large, body.confirm_large_again, _actor(request))


@app.put("/api/spiderfoot/scope")
def sf_update_scope(body: ScopeAuthorization, request: Request,
                    x_admin_token: str | None = Header(default=None, alias="X-Admin-Token")):
    """Registra/renova a comprovação de autorização (responsável, referência e validade)."""
    _sf_admin(x_admin_token, request)
    return _sf_call(spiderfoot.update_scope, body.domain, body.responsible, body.reference, body.valid_until, body.note, _actor(request))


@app.delete("/api/spiderfoot/scope")
def sf_remove_scope(domain: str, request: Request, x_admin_token: str | None = Header(default=None, alias="X-Admin-Token")):
    _sf_admin(x_admin_token, request)
    return _sf_call(spiderfoot.remove_scope, domain, _actor(request))


@app.post("/api/spiderfoot/scans")
def sf_start(body: SpiderFootScanRequest, request: Request, x_admin_token: str | None = Header(default=None, alias="X-Admin-Token")):
    """Inicia um escaneamento. O perfil ativo exige escopo com autorização válida, administrador, confirmação e alvo digitado."""
    return _sf_call(spiderfoot.start_scan, body.target, body.profile, name=body.name, term=body.term,
                    modules=body.modules, confirm_active=body.confirm_active, admin_ok=_admin_ok(request, x_admin_token),
                    confirm_target=body.confirm_target, actor=_actor(request))


@app.get("/api/spiderfoot/scans")
def sf_scans(remote: bool = True):
    return _sf_call(spiderfoot.list_scans, remote)


@app.get("/api/spiderfoot/scans/{scan_id}")
def sf_scan(scan_id: str):
    return _sf_call(spiderfoot.scan_status, scan_id)


@app.post("/api/spiderfoot/scans/{scan_id}/stop")
def sf_stop(scan_id: str):
    return _sf_call(spiderfoot.stop_scan, scan_id)


@app.get("/api/spiderfoot/scans/{scan_id}/results")
def sf_results(scan_id: str, local: bool = False):
    """Resultados normalizados no modelo da plataforma (local=true usa apenas o que já foi salvo)."""
    return _sf_call(spiderfoot.results, scan_id, local_only=local)


@app.get("/api/spiderfoot/scans/{scan_id}/correlations")
def sf_correlations(scan_id: str):
    return _sf_call(spiderfoot.correlations, scan_id)


@app.post("/api/spiderfoot/scans/{scan_id}/import")
def sf_import(scan_id: str, body: SpiderFootImport | None = None):
    """Importa domínios parecidos (marca), ativos expostos (postura) e IOCs (histórico)."""
    body = body or SpiderFootImport()
    return _sf_call(spiderfoot.import_scan, scan_id, body.term, body.partial)


@app.get("/api/spiderfoot/lookalikes")
def sf_lookalikes(term: str | None = None, limit: int = 1000):
    return {"items": spiderfoot.lookalikes(term, limit)}


@app.get("/api/spiderfoot/posture-context")
def sf_posture_context(domain: str):
    return _sf_call(spiderfoot.posture_context, domain)


# ============================================================================ base de conhecimento STIX 2.1 (v2.3.0)
class BundleRequest(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=2000)
    include_neighbors: bool = False
    include_expired: bool = False


class AttackImport(BaseModel):
    use_cache: bool = True


class MigrateRequest(BaseModel):
    full: bool = False


def _kb_call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(409, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except requests.RequestException as exc:
        code = getattr(getattr(exc, "response", None), "status_code", None)
        raise HTTPException(502, f"Falha ao baixar o ATT&CK{f' (HTTP {code})' if code else ''}") from exc


def _bulk_admin(request: Request, token: str | None) -> None:
    """Importações em massa: papel admin (autenticação ativa) ou sessão do cofre (autenticação desativada)."""
    user = _current_user(request)
    if auth.enabled():
        if user.get("role") != "admin":
            raise HTTPException(403, "Permissão de administrador necessária.")
    elif not (token and vault.check_session(token)):
        raise HTTPException(403, "Autenticação desativada: importações em massa exigem a sessão administrativa do cofre.")


def _types(value: str | None) -> list[str]:
    return [t.strip() for t in (value or "").split(",") if t.strip()][:20]


@app.get("/api/knowledge/stats")
def kb_stats():
    return kgraph.stats()


@app.get("/api/knowledge/objects")
def kb_objects(q: str = "", types: str | None = None, limit: int = 50):
    """Busca por hash, IP, domínio, URL, CVE, ID do ATT&CK (T1486, G0007) ou nome de ator/malware."""
    return _kb_call(kgraph.search, q, _types(types), limit)


@app.get("/api/knowledge/objects/{object_id}")
def kb_object(object_id: str):
    return _kb_call(kgraph.get_object, object_id)


@app.get("/api/knowledge/objects/{object_id}/neighbors")
def kb_neighbors(object_id: str, types: str | None = None, min_confidence: int = 0, limit: int = 60, reference: bool = True):
    return _kb_call(kgraph.neighbors, object_id, _types(types), max(0, min(100, min_confidence)), limit, reference)


@app.get("/api/knowledge/relationships")
def kb_relationships(source: str | None = None, target: str | None = None, type: str | None = None, limit: int = 200):
    return _kb_call(kgraph.relationships, source, target, type, limit)


@app.get("/api/knowledge/reports")
def kb_reports(q: str = "", limit: int = 100):
    return _kb_call(kgraph.reports, limit, q)


@app.get("/api/knowledge/reports/{report_id}")
def kb_report(report_id: str):
    return _kb_call(kgraph.get_report, report_id)


@app.get("/api/knowledge/provenance/{object_id}")
def kb_provenance(object_id: str):
    """'De onde veio isso?' para um objeto ou relação."""
    return _kb_call(kgraph.provenance, object_id)


@app.get("/api/knowledge/bundle/{object_id}")
def kb_bundle_one(object_id: str, neighbors: bool = True, include_expired: bool = False):
    return _kb_call(kgraph.bundle, [object_id], neighbors, None, include_expired)


@app.post("/api/knowledge/bundle")
def kb_bundle(body: BundleRequest):
    """Bundle STIX 2.1 da visão atual do grafo (objetos + relações + relatórios + identidades + TLP)."""
    return _kb_call(kgraph.bundle, body.ids, body.include_neighbors, None, body.include_expired)


@app.get("/api/knowledge/matrix")
def kb_matrix(object_id: str | None = None, ioc: str | None = None, only_highlighted: bool = False):
    if not object_id and not ioc:
        raise HTTPException(422, "Informe object_id ou ioc.")
    return _kb_call(kgraph.matrix, object_id, ioc, only_highlighted)


@app.get("/api/knowledge/matrix/navigator")
def kb_navigator(object_id: str | None = None, ioc: str | None = None):
    """Camada do ATT&CK Navigator (JSON) com as técnicas destacadas."""
    if not object_id and not ioc:
        raise HTTPException(422, "Informe object_id ou ioc.")
    return kgraph.navigator_layer(_kb_call(kgraph.matrix, object_id, ioc, True))


@app.post("/api/knowledge/attack/import")
def kb_attack_import(request: Request, body: AttackImport | None = None,
                     x_admin_token: str | None = Header(default=None, alias="X-Admin-Token")):
    """Importa o MITRE ATT&CK Enterprise (cache local de 7 dias ou download do endereço oficial)."""
    _bulk_admin(request, x_admin_token)
    body = body or AttackImport()
    return _kb_call(lambda: kattack.import_bundle(kattack.fetch_bundle(force=not body.use_cache)))


@app.post("/api/knowledge/migrate")
def kb_migrate_route(request: Request, body: MigrateRequest | None = None,
                     x_admin_token: str | None = Header(default=None, alias="X-Admin-Token")):
    """Reprocessa o histórico de investigações na base de conhecimento (idempotente)."""
    _bulk_admin(request, x_admin_token)
    return _kb_call(kb_migrate, (body or MigrateRequest()).full)


# ============================================================================ ransomware.live (v2.3.0)
class RansomwareImport(BaseModel):
    iocs: bool = True
    victims: bool = True


def _rl_call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except ransomware_live.RateLimited as exc:
        return JSONResponse({"detail": str(exc), "retry_after": exc.retry_after, "code": "rate_limited"}, status_code=429,
                            headers={"Retry-After": str(exc.retry_after)})
    except ransomware_live.NotConfigured as exc:
        raise HTTPException(409, str(exc)) from exc
    except ransomware_live.NotAvailable as exc:
        raise HTTPException(409, str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(409, str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except ransomware_live.RansomwareLiveError as exc:
        raise HTTPException(502, str(exc)) from exc


@app.get("/api/ransomware/status")
def rw_status():
    """Modo em uso (PRO/v2/desativado), chave, países, limites e avisos (não contata o serviço)."""
    return ransomware_live.status()


@app.post("/api/ransomware/test")
def rw_test():
    """Testa a chave PRO em /validate."""
    return _rl_call(ransomware_live.test_connection)


@app.get("/api/ransomware/groups")
def rw_groups():
    return _rl_call(ransomware_live.groups)


@app.get("/api/ransomware/group/{name}")
def rw_group(name: str):
    return _rl_call(ransomware_live.group, name)


@app.get("/api/ransomware/victims/recent")
def rw_victims_recent(countries: str | None = None, sector: str | None = None):
    return _rl_call(ransomware_live.victims_recent, [c for c in (countries or "").split(",") if c.strip()] or None, sector)


@app.get("/api/ransomware/victims/search")
def rw_victims_search(q: str):
    return _rl_call(ransomware_live.victims_search, q)


@app.get("/api/ransomware/iocs/{group}")
def rw_iocs(group: str):
    return _rl_call(ransomware_live.iocs, group)


@app.post("/api/ransomware/import/{group}")
def rw_import(group: str, request: Request, body: RansomwareImport | None = None,
              x_admin_token: str | None = Header(default=None, alias="X-Admin-Token")):
    """Importa o grupo para o grafo (intrusion-set, técnicas, ferramentas, IOCs e vítimas NÃO verificadas)."""
    _bulk_admin(request, x_admin_token)
    body = body or RansomwareImport()
    return _rl_call(ransomware_live.import_group, group, body.iocs, body.victims)


# ============================================================================ varredura ativa autorizada (v2.3.0)
class ActiveScanRequest(BaseModel):
    target: str = Field(min_length=4, max_length=253)
    confirm_active: bool = False
    confirm_target: str | None = Field(default=None, max_length=253)
    use_spiderfoot: bool = True
    use_nuclei: bool = True
    modules: list[str] | None = Field(default=None, max_length=30)
    severity: list[str] | None = Field(default=None, max_length=5)
    tags: list[str] | None = Field(default=None, max_length=20)
    rate_limit: int | None = Field(default=None, ge=1, le=500)
    concurrency: int | None = Field(default=None, ge=1, le=50)
    allow_dangerous: list[str] | None = Field(default=None, max_length=5)
    ports: str | None = Field(default=None, max_length=200)
    wait: bool = False


class ActiveSettings(BaseModel):
    include_in_score: bool | None = None
    epss_threshold: float | None = Field(default=None, ge=0, le=1)


class ValidateBody(BaseModel):
    validated: bool = True


def _act_call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except spiderfoot.SpiderFootForbidden as exc:
        raise HTTPException(403, str(exc)) from exc
    except (nuclei.NucleiMissing, pdtools.ToolMissing) as exc:
        raise HTTPException(409, str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except (nuclei.NucleiError, pdtools.ToolError, spiderfoot.SpiderFootError) as exc:
        raise HTTPException(502, str(exc)) from exc


@app.get("/api/active/status")
def act_status():
    """Perfil ativo, SpiderFoot (com sonda), ferramentas ProjectDiscovery, nuclei, escopo e configurações."""
    return active_findings.status()


@app.post("/api/active/scan")
def act_scan(body: ActiveScanRequest, request: Request, x_admin_token: str | None = Header(default=None, alias="X-Admin-Token")):
    """"Varrer domínio autorizado": subfinder → dnsx → Shodan (passivo) → SpiderFoot ativo → naabu → httpx → nuclei → fila "Corrigir primeiro"."""
    opts = {"severity": body.severity, "tags": body.tags, "rate_limit": body.rate_limit, "concurrency": body.concurrency,
            "allow_dangerous": body.allow_dangerous, "ports": body.ports}
    return _act_call(active_findings.start_flow, body.target, admin_ok=_admin_ok(request, x_admin_token),
                     confirm_active=body.confirm_active, confirm_target=body.confirm_target, actor=_actor(request),
                     use_spiderfoot=body.use_spiderfoot, modules=body.modules, use_nuclei=body.use_nuclei, nuclei_options=opts,
                     wait=body.wait)


@app.get("/api/active/runs")
def act_runs(target: str | None = None, limit: int = 50):
    return {"runs": active_findings.runs(target, max(1, min(500, limit)))}


@app.get("/api/active/runs/{run_id}")
def act_run(run_id: str):
    return _act_call(active_findings.get_run, run_id)


@app.post("/api/active/runs/{run_id}/cancel")
def act_cancel(run_id: str, request: Request):
    return _act_call(active_findings.cancel_run, run_id, _actor(request))


@app.post("/api/active/scans/{scan_id}/process")
def act_process(scan_id: str, request: Request):
    """Processa um escaneamento ATIVO já concluído no SpiderFoot (sem nova varredura)."""
    return _act_call(active_findings.process_scan, scan_id, _actor(request))


@app.get("/api/active/findings")
def act_findings(target: str | None = None, status: str | None = None, severity: str | None = None, evidence: str | None = None,
                 include_fixed: bool = True, limit: int = 2000):
    """Fila "Corrigir primeiro" (KEV + ransomware → KEV → EPSS → CVSS → serviços expostos)."""
    return {"findings": active_findings.list_findings(target, status, severity, evidence, include_fixed, limit),
            "order": [active_findings.PRIORITY_LABELS[i] for i in range(1, 7)]}


@app.get("/api/active/kpis")
def act_kpis(target: str | None = None):
    return active_findings.kpis(target)


@app.get("/api/active/diff")
def act_diff(target: str):
    return active_findings.diff(target)


@app.get("/api/active/inventory")
def act_inventory(target: str | None = None):
    return {"assets": active_findings.inventory(target)}


@app.get("/api/active/plan")
def act_plan(target: str | None = None, format: str = "json"):
    """Plano de correção ordenado por prioridade (json, csv ou md)."""
    if format not in ("json", "csv", "md"):
        raise HTTPException(422, "Formato inválido: use json, csv ou md.")
    data = active_findings.remediation_plan(target, format)
    if format == "json":
        return data
    from fastapi.responses import Response
    media = "text/csv; charset=utf-8" if format == "csv" else "text/markdown; charset=utf-8"
    name = f"cti-plano-de-correcao-{(target or 'todos').replace('/', '_')}.{format}"
    return Response(content=data.encode("utf-8"), media_type=media, headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.post("/api/active/findings/{finding_id}/validate")
def act_validate(finding_id: str, body: ValidateBody, request: Request):
    return _act_call(active_findings.set_validated, finding_id, body.validated, _actor(request))


@app.get("/api/active/settings")
def act_settings():
    return active_findings.get_settings()


@app.post("/api/active/settings")
def act_save_settings(body: ActiveSettings, request: Request):
    return _act_call(active_findings.save_settings, {k: v for k, v in {"include_in_score": body.include_in_score,
                                                                       "epss_threshold": body.epss_threshold}.items() if v is not None},
                     _actor(request))


@app.get("/api/active/audit")
def act_audit(limit: int = 300):
    return {"events": spiderfoot.list_audit(limit)}


@app.get("/api/active/tools")
def act_tools():
    return {"tools": pdtools.status(), "nuclei": nuclei.status()}


@app.post("/api/active/tools/{tool}/test")
def act_tool_test(tool: str, request: Request):
    """Teste local da ferramenta (`<ferramenta> -version`); não contata nenhum alvo."""
    if tool not in pdtools.TOOLS:
        raise HTTPException(404, "Ferramenta desconhecida.")
    out = _act_call(pdtools.version, tool)
    spiderfoot.audit(f"teste {tool}", None, "ok", out.get("version") or "", _actor(request))
    return out


@app.post("/api/active/nuclei/update-templates")
def act_nuclei_update(request: Request):
    out = _act_call(nuclei.update_templates)
    spiderfoot.audit("nuclei: atualizar templates", None, "ok", out.get("output", "")[:300], _actor(request))
    return out


# ============================================================================ v2.3.0 — regras YARA
from . import yara_rules  # noqa: E402


class YaraOptions(BaseModel):
    filesize: bool = True
    nocase: bool = True
    wide: bool = True
    single: bool = True


class YaraGenerateRequest(BaseModel):
    iocs: list[str] = Field(default_factory=list, max_length=500)
    object_id: str | None = Field(default=None, max_length=120)
    group: str | None = Field(default=None, max_length=64)
    description: str | None = Field(default=None, max_length=500)
    options: YaraOptions = Field(default_factory=YaraOptions)


class YaraValidateRequest(BaseModel):
    rule: str = Field(min_length=1, max_length=500_000)


class YaraSaveRequest(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    rule: str = Field(min_length=1, max_length=500_000)
    source_kind: str = Field(default="ioc", max_length=40)
    source_ref: str | None = Field(default=None, max_length=200)
    iocs: list[Any] = Field(default_factory=list, max_length=500)


def _yara_call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(403, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/api/yara/generate")
def yara_generate(body: YaraGenerateRequest, request: Request):
    """Gera regra(s) YARA a partir de IOCs, de um objeto do grafo ou de um grupo de ransomware (nada é executado)."""
    if not body.iocs and not body.object_id and not body.group:
        raise HTTPException(422, "Informe IOCs, um objeto do grafo ou um grupo.")
    out = _yara_call(yara_rules.generate, body.iocs, object_id=body.object_id, group=body.group, author=_actor(request),
                     options=body.options.model_dump() if hasattr(body.options, "model_dump") else dict(body.options),
                     description=body.description)
    if not out["ok"]:
        raise HTTPException(422, "Nenhum IOC utilizável para regra YARA: " + "; ".join(out["warnings"][:5]))
    return out


@app.post("/api/yara/validate")
def yara_validate(body: YaraValidateRequest):
    """Compila/valida a regra (yara-python → yarac/yara → verificação básica). Nunca aplica a regra a arquivos do usuário."""
    return _yara_call(yara_rules.validate, body.rule)


@app.get("/api/yara/rules")
def yara_list(q: str | None = None, source_kind: str | None = None, limit: int = 500):
    return {"rules": yara_rules.list_rules(q, source_kind, limit)}


@app.get("/api/yara/rules/export")
def yara_export(q: str | None = None, source_kind: str | None = None):
    """Biblioteca inteira (ou filtrada) em um único arquivo .yar."""
    from fastapi.responses import Response
    rules = yara_rules.list_rules(q, source_kind, 2000)
    if not rules:
        raise HTTPException(404, "Biblioteca de regras vazia.")
    return Response(content=yara_rules.export_all(rules).encode("utf-8"), media_type="text/plain; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="cti-regras-yara.yar"'})


@app.post("/api/yara/rules")
def yara_save(body: YaraSaveRequest, request: Request):
    """Salva na biblioteca (após validação) e liga ao grafo: indicator (pattern_type yara) based-on os IOCs, com relatório."""
    return _yara_call(yara_rules.save_rule, body.name, body.rule, author=_actor(request), source_kind=body.source_kind,
                      source_ref=body.source_ref, iocs=body.iocs)


@app.get("/api/yara/rules/{rule_id}")
def yara_get(rule_id: int):
    return _yara_call(yara_rules.get_rule, rule_id)


@app.delete("/api/yara/rules/{rule_id}")
def yara_delete(rule_id: int, request: Request):
    user = getattr(request.state, "user", None) or {}
    is_admin = (not auth.enabled()) or user.get("role") == "admin"
    return _yara_call(yara_rules.delete_rule, rule_id, _actor(request), is_admin)


# ============================================================================ v2.3.0 — Shodan REST API (paga, passiva)
from . import shodan_api  # noqa: E402


class ShodanSettingsRequest(BaseModel):
    use_api: bool | None = None
    max_query_credits_per_day: int | None = Field(default=None, ge=0, le=100000)
    scan_budget: int | None = Field(default=None, ge=0, le=1000)


class ShodanSearchRequest(BaseModel):
    query: str = Field(min_length=2, max_length=1000)
    facets: str | None = Field(default=None, max_length=200)
    page: int = Field(default=1, ge=1, le=100)
    confirm: bool = False


class ShodanDomainRequest(BaseModel):
    domain: str = Field(min_length=3, max_length=253)
    confirm: bool = False


class ShodanAlertRequest(BaseModel):
    name: str = Field(default="CTI — escopo autorizado", max_length=100)
    ips: list[str] = Field(min_length=1, max_length=100)
    expires: int = Field(default=0, ge=0, le=31536000)


def _shodan_call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except shodan_api.ShodanError as exc:
        raise HTTPException(exc.status, shodan_api.redact(exc)) from None
    except PermissionError as exc:
        raise HTTPException(403, str(exc)) from None
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None


@app.get("/api/shodan/status")
def shodan_status():
    """Modo (API paga ou InternetDB), créditos usados hoje e limites locais. Não contata o Shodan."""
    return shodan_api.status()


@app.post("/api/shodan/test")
def shodan_test():
    """`/api-info`: plano, créditos de consulta/varredura e IPs monitorados (não consome créditos)."""
    return _shodan_call(shodan_api.test_connection)


@app.post("/api/shodan/settings")
def shodan_settings(body: ShodanSettingsRequest, request: Request):
    user = getattr(request.state, "user", None) or {}
    if auth.enabled() and user.get("role") != "admin":
        raise HTTPException(403, "Somente administradores alteram a configuração do Shodan.")
    vals = {k: v for k, v in {"use_api": body.use_api, "max_query_credits_per_day": body.max_query_credits_per_day,
                              "scan_budget": body.scan_budget}.items() if v is not None}
    out = _shodan_call(shodan_api.save_settings, vals)
    spiderfoot.audit("shodan: configuração", None, "ok", json.dumps(vals, ensure_ascii=False)[:300], _actor(request))
    return out


@app.get("/api/shodan/host/{ip}")
def shodan_host(ip: str, history: bool = False, minify: bool = False):
    """Banners completos de um IP (dados indexados; não consome créditos de consulta)."""
    return _shodan_call(shodan_api.host, ip, history=history, minify=minify)


@app.get("/api/shodan/count")
def shodan_count(query: str, facets: str | None = None):
    """Total de resultados (não consome créditos)."""
    return _shodan_call(shodan_api.count, query, facets)


@app.post("/api/shodan/search")
def shodan_search(body: ShodanSearchRequest):
    """Busca (filtro ou página > 1 consome 1 crédito; páginas além da 1ª exigem confirm=true)."""
    return _shodan_call(shodan_api.search, body.query, body.facets, body.page, body.confirm)


@app.post("/api/shodan/dns/domain")
def shodan_dns_domain(body: ShodanDomainRequest, request: Request):
    """Subdomínios/registros do domínio raiz AUTORIZADO (1 crédito; confirm=true)."""
    out = _shodan_call(shodan_api.dns_domain, body.domain, body.confirm)
    spiderfoot.audit("shodan: dns/domain", out["domain"], "ok", f"{len(out['subdomains'])} subdomínios; 1 crédito", _actor(request))
    return out


@app.get("/api/shodan/dns/resolve")
def shodan_dns_resolve(hostnames: str):
    return _shodan_call(shodan_api.dns_resolve, hostnames.split(","))


@app.get("/api/shodan/dns/reverse")
def shodan_dns_reverse(ips: str):
    return _shodan_call(shodan_api.dns_reverse, ips.split(","))


@app.get("/api/shodan/alerts")
def shodan_alerts():
    return _shodan_call(shodan_api.list_alerts)


@app.get("/api/shodan/alerts/triggers")
def shodan_alert_triggers():
    return _shodan_call(shodan_api.alert_triggers)


@app.post("/api/shodan/alerts")
def shodan_alert_create(body: ShodanAlertRequest, request: Request):
    """Shodan Monitor: alerta para IPs/CIDRs do escopo autorizado (admin)."""
    user = getattr(request.state, "user", None) or {}
    if auth.enabled() and user.get("role") != "admin":
        raise HTTPException(403, "Somente administradores criam alertas do Shodan Monitor.")
    return _shodan_call(shodan_api.create_alert, body.name, body.ips, body.expires, _actor(request))


@app.delete("/api/shodan/alerts/{alert_id}")
def shodan_alert_delete(alert_id: str, request: Request):
    user = getattr(request.state, "user", None) or {}
    if auth.enabled() and user.get("role") != "admin":
        raise HTTPException(403, "Somente administradores removem alertas do Shodan Monitor.")
    return _shodan_call(shodan_api.delete_alert, alert_id, _actor(request))


# ============================================================================ v2.4.0 — banco de dados (Elasticsearch/OpenSearch)
class StorageMigrateRequest(BaseModel):
    dry_run: bool = True
    confirm: bool = False
    batch: int = Field(default=500, ge=10, le=5000)
    reset: bool = False
    tables: list[str] | None = Field(default=None, max_length=40)


def _storage_call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except StorageError as exc:
        raise HTTPException(exc.status, str(exc)) from None
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from None


def _storage_audit(request: Request, action: str, outcome: str, detail: str = "") -> None:
    try:
        spiderfoot.audit(f"banco de dados: {action}", None, outcome, detail[:300], _actor(request))
    except Exception:  # noqa: BLE001 - auditoria nunca derruba a operação
        pass


@app.get("/api/storage/status")
def storage_status(probe: bool = True):
    """Backend atual, configuração (sem segredos), fila do outbox, migração e — com probe — saúde/índices do cluster."""
    return _storage_call(es_store.status, probe)


@app.post("/api/storage/test")
def storage_test(request: Request):
    out = _storage_call(es_store.test_connection)
    _storage_audit(request, "testar conexão", "ok" if out.get("ok") else "atenção", out.get("message", ""))
    return out


@app.post("/api/storage/init")
def storage_init(request: Request):
    """Cria/atualiza ILM (ou ISM), modelos de índice, índices iniciais e aliases de leitura/escrita (idempotente)."""
    try:
        out = _storage_call(es_store.init)
    except HTTPException as exc:
        _storage_audit(request, "inicializar índices", "erro", str(exc.detail))
        raise
    _storage_audit(request, "inicializar índices", "ok", f"{len(out['created'])} criado(s), {len(out['existing'])} existente(s)")
    return out


@app.post("/api/storage/migrate")
def storage_migrate(body: StorageMigrateRequest, request: Request):
    """Migração SQLite → cluster. dry_run=true (padrão) só planeja; a execução exige confirm=true e roda em segundo plano."""
    if body.dry_run:
        return _storage_call(es_store.migration_plan, None, body.tables)
    if not body.confirm:
        raise HTTPException(409, "Confirme a migração (confirm=true) depois de revisar o ensaio (dry-run).")
    if es_store.migration_progress().get("running"):
        raise HTTPException(409, "Já existe uma migração em andamento.")
    import threading

    def run():
        try:
            res = es_store.migrate(batch=body.batch, reset=body.reset, only=body.tables)
            _storage_audit(request, "migrar do SQLite", "ok" if res["ok"] else "divergências", json.dumps(res["totals"]))
        except Exception as exc:  # noqa: BLE001 - erro fica no progresso
            _storage_audit(request, "migrar do SQLite", "erro", type(exc).__name__)
    threading.Thread(target=run, name="cti-storage-migrate", daemon=True).start()
    for _ in range(20):  # devolve com o progresso já iniciado
        if es_store.migration_progress().get("started_at"):
            break
        import time as _t
        _t.sleep(0.05)
    return {"started": True, "progress": es_store.migration_progress()}


@app.get("/api/storage/migrate/status")
def storage_migrate_status():
    return {"progress": es_store.migration_progress()}


@app.post("/api/storage/flush")
def storage_flush(request: Request):
    """“Sincronizar agora”: envia a fila do outbox ao cluster."""
    if not storage_is_cluster():
        raise HTTPException(409, "Backend atual é o SQLite: não há fila de sincronização. Defina CTI_STORAGE_BACKEND=elasticsearch.")
    es_store.reset_runtime_backoff()
    out = _storage_call(es_store.flush)
    _storage_audit(request, "sincronizar agora", "ok", json.dumps(out))
    return out


@app.get("/api/storage/kpis")
def storage_kpis():
    """Indicadores por agregação no cluster (documentos por tipo, severidade, KEV, exploit público, menções em 30 dias)."""
    if not storage_is_cluster():
        raise HTTPException(409, "Indicadores por agregação disponíveis com o backend Elasticsearch/OpenSearch.")
    return _storage_call(es_store.kpis)


@app.get("/api/storage/browse")
def storage_browse(type: str, size: int = 50, after: str | None = None):
    """Documentos de um índice com paginação search_after (após = JSON do cursor devolvido)."""
    cursor = json.loads(after) if after else None
    return _storage_call(es_store.browse, type, size, cursor)


@app.get("/api/search")
def global_search(q: str, types: str | None = None, size: int = 20, after: str | None = None):
    """Busca global (“Buscar em tudo”) em objetos STIX, investigações, achados, evidências, notícias, menções, vazamentos,
    Shodan e YARA. Requer o backend Elasticsearch/OpenSearch."""
    if not storage_is_cluster():
        raise HTTPException(409, "A busca global usa o Elasticsearch/OpenSearch (CTI_STORAGE_BACKEND=elasticsearch). "
                                 "No SQLite, use a busca de cada área.")
    try:
        cursor = json.loads(after) if after else None
    except ValueError:
        raise HTTPException(422, "Cursor de paginação inválido.") from None
    return _storage_call(es_store.global_search, q, _types(types) or None, size, cursor)


# ============================================================================ v2.4.0 — Shodan Exploits e Honeyscore
@app.get("/api/shodan/exploits/{cve}")
def shodan_exploits(cve: str, refresh: bool = False):
    """Metadados de exploits públicos para a CVE (fonte, data, link — nunca código). 1 crédito por busca nova (cache)."""
    return _shodan_call(shodan_api.exploits_for_cve, cve, None, refresh)


@app.get("/api/shodan/honeyscore/{ip}")
def shodan_honeyscore(ip: str, refresh: bool = False):
    """Probabilidade 0–1 de honeypot; “possível honeypot” acima do limite — nunca confirmado, nunca sinal de malícia."""
    return _shodan_call(shodan_api.honeyscore, ip, None, refresh)


# ============================================================================ v2.4.0 (etapa 2) — inferência e decaimento
from .knowledge import inference as kinference, decay as kdecay  # noqa: E402


class RuleToggle(BaseModel):
    enabled: bool


class DecaySettingsBody(BaseModel):
    half_life_days: dict[str, int] | None = None
    expire_score: int | None = Field(default=None, ge=1, le=99)


@app.get("/api/inference/rules")
def inference_rules():
    return {"rules": kinference.rules_state(), "settings": kinference.settings()}


@app.post("/api/inference/rules/{rule_id}")
def inference_rule_toggle(rule_id: str, body: RuleToggle, request: Request):
    out = _kb_call(kinference.set_rule, rule_id, body.enabled, _actor(request))
    spiderfoot.audit(f"inferência: regra {'ligada' if body.enabled else 'desligada'}", rule_id, "ok", "", _actor(request))
    return out


@app.post("/api/inference/run")
def inference_run(request: Request):
    """Reexecuta todas as regras ligadas (idempotente; remove inferências sem base) e recalcula o decaimento."""
    out = kinference.run(trigger=f"sob demanda ({_actor(request) or 'usuário'})")
    out["decay"] = kdecay.refresh()
    spiderfoot.audit("inferência: executar", None, "ok", json.dumps({k: out[k] for k in ("created", "kept", "removed")}), _actor(request))
    return out


@app.get("/api/inference/runs")
def inference_runs(limit: int = 20):
    return {"runs": kinference.runs(limit)}


@app.get("/api/inference/edges")
def inference_edges(rule: str | None = None, limit: int = 200):
    return {"edges": kinference.inferred_edges(rule, limit)}


@app.get("/api/decay/settings")
def decay_settings():
    return kdecay.settings()


@app.post("/api/decay/settings")
def decay_save_settings(body: DecaySettingsBody, request: Request):
    raw = body.model_dump() if hasattr(body, "model_dump") else body.dict()
    out = _kb_call(kdecay.save_settings, {k: v for k, v in raw.items() if v is not None})
    spiderfoot.audit("decaimento: configuração", None, "ok", json.dumps(out["half_life_days"]), _actor(request))
    return out


@app.post("/api/decay/refresh")
def decay_refresh():
    return kdecay.refresh()


@app.get("/api/decay/iocs")
def decay_iocs(status: str | None = None, type: str | None = None, limit: int = 500):
    return _kb_call(kdecay.listing, status, type, limit)


@app.get("/api/decay/iocs/{object_id}")
def decay_ioc(object_id: str):
    return _kb_call(kdecay.detail, object_id)


@app.get("/api/decay/feed")
def decay_feed(format: str = "json", type: str | None = None, min_score: float = 0):
    """Feed de IOCs ATIVOS (vencidos excluídos): json, csv ou stix."""
    out = _kb_call(kdecay.feed, format, type, min_score)
    if format == "csv":
        return Response(content=out.encode("utf-8"), media_type="text/csv; charset=utf-8",
                  headers={"Content-Disposition": "attachment; filename=cti-iocs-ativos.csv"})
    return out
