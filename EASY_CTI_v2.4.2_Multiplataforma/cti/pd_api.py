"""Rotas da v2.4.0 (etapa 4): tlsx, uncover, asnmap, vulnx e notify (ProjectDiscovery). Permissões (administrador ×
analista) aplicadas pelo middleware de ``cti.api``; ações ativas (tlsx) e a inclusão de faixas no escopo (asnmap) exigem
também a sessão do cofre (``X-Admin-Token``)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Header, HTTPException, Request
from pydantic import BaseModel, Field

from . import asnmap, auth, notify, pdtools, spiderfoot, tlsx_posture, uncover, vault, vulnx

router = APIRouter()


def _actor(request: Request) -> str | None:
    return (getattr(request.state, "user", None) or {}).get("username")


def _admin_ok(request: Request, token: str | None) -> bool:
    user = getattr(request.state, "user", None) or {}
    role_ok = (not auth.enabled()) or user.get("role") == "admin"
    return bool(token) and vault.check_session(token) and role_ok


def _call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except spiderfoot.SpiderFootForbidden as exc:
        raise HTTPException(403, str(exc)) from exc
    except spiderfoot.SpiderFootConflict as exc:
        raise HTTPException(409, str(exc)) from exc
    except pdtools.ToolMissing as exc:
        raise HTTPException(409, str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(403, str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(404 if "não encontrad" in str(exc) else 409, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except pdtools.ToolError as exc:
        raise HTTPException(502, str(exc)) from exc


def _dump(m: BaseModel) -> dict[str, Any]:
    d = m.model_dump() if hasattr(m, "model_dump") else m.dict()
    return {k: v for k, v in d.items() if v is not None}


# ============================================================================ visão geral (cards em Integrações)
@router.get("/api/pd/overview")
def pd_overview():
    st = pdtools.status()
    tl, un, an, vx, nt = tlsx_posture.status(), uncover.status(), asnmap.status(), vulnx.status(), notify.status()
    return {"tools": {k: st[k] for k in pdtools.STAGE4},
            "tlsx": {"open": tl["open"], "by_severity": tl["by_severity"], "last_run": tl["last_run"], "include_in_score": tl["settings"]["include_in_score"]},
            "uncover": {"engines_configured": sum(1 for e in un["engines"].values() if e["configured"]), "engines": len(un["engines"]),
                        "vault_unlocked": un["vault_unlocked"], "last_search": (un["searches"] or [None])[0], "daily_limit": un["daily_limit"]},
            "asnmap": {"key_configured": an["key_configured"], "suggestions": an["suggestions"]},
            "vulnx": {"key_configured": vx["key_configured"], "cache_entries": vx["cache_entries"], "enrich_queue": vx["settings"]["enrich_queue"]},
            "notify": {"enabled": nt["settings"]["enabled"], "events": nt["settings"]["events"], "channels": {k: v["enabled"] for k, v in nt["channels"].items()},
                       "last": nt["last"], "sent_last_hour": nt["sent_last_hour"]},
            "note": "Integrações exercitadas só com subprocesso SIMULADO no ambiente de validação — validar com as versões instaladas."}


# ============================================================================ tlsx
class TlsScan(BaseModel):
    target: str = Field(min_length=1, max_length=253)
    confirm_active: bool = False
    confirm_target: str | None = Field(default=None, max_length=253)
    wait: bool = False


class TlsSettings(BaseModel):
    include_in_score: bool | None = None
    expiry_warn_days: int | None = None
    ports: str | None = Field(default=None, max_length=120)
    enumerate_ciphers: bool | None = None


@router.get("/api/tlsx/status")
def tlsx_status():
    return tlsx_posture.status()


@router.post("/api/tlsx/scan")
def tlsx_scan(body: TlsScan, request: Request, x_admin_token: str | None = Header(default=None, alias="X-Admin-Token")):
    """Postura TLS (ATIVO): mesmas travas do perfil ativo — escopo autorizado, administrador + cofre, confirmação e janela."""
    return _call(tlsx_posture.start, body.target, admin_ok=_admin_ok(request, x_admin_token), confirm_active=body.confirm_active,
                 confirm_target=body.confirm_target, actor=_actor(request), wait=body.wait)


@router.get("/api/tlsx/runs")
def tlsx_runs(target: str | None = None, limit: int = 30):
    return {"runs": tlsx_posture.runs(target, limit)}


@router.get("/api/tlsx/runs/{run_id}")
def tlsx_run(run_id: str):
    return _call(tlsx_posture.get_run, run_id)


@router.get("/api/tlsx/findings")
def tlsx_findings(target: str | None = None, status: str | None = None):
    return {"findings": tlsx_posture.findings(target, status), "diff": tlsx_posture.diff(target) if target else None}


@router.get("/api/tlsx/hosts")
def tlsx_hosts(target: str | None = None):
    return {"hosts": tlsx_posture.hosts(target)}


@router.get("/api/tlsx/settings")
def tlsx_settings():
    return tlsx_posture.get_settings()


@router.post("/api/tlsx/settings")
def tlsx_save_settings(body: TlsSettings, request: Request):
    return _call(tlsx_posture.save_settings, _dump(body), _actor(request))


# ============================================================================ uncover
class UncoverSearch(BaseModel):
    target: str = Field(min_length=1, max_length=253)
    engines: list[str] | None = Field(default=None, max_length=10)
    limit: int | None = Field(default=None, ge=1, le=500)


@router.get("/api/uncover/status")
def uncover_status():
    return uncover.status()


@router.post("/api/uncover/search")
def uncover_search(body: UncoverSearch, request: Request):
    """Consulta PASSIVA (créditos dos motores); resultados "visto por <motor>", nunca confirmados."""
    return _call(uncover.search, body.target, body.engines, body.limit, _actor(request))


@router.get("/api/uncover/results")
def uncover_results(target: str | None = None, engine: str | None = None, limit: int = 500):
    return {"results": uncover.results(target, engine, None, limit)}


# ============================================================================ asnmap
class AsnLookup(BaseModel):
    query: str = Field(min_length=2, max_length=120)


class AsnAccept(BaseModel):
    responsible: str = Field(default="", max_length=120)
    reference: str = Field(default="", max_length=200)
    valid_until: str = Field(default="", max_length=10)
    note: str = Field(default="", max_length=300)
    confirm_large: bool = False
    confirm_large_again: bool = False


@router.get("/api/asnmap/status")
def asnmap_status():
    return asnmap.status()


@router.post("/api/asnmap/lookup")
def asnmap_lookup(body: AsnLookup, request: Request):
    """Somente SUGERE faixas: nada entra no escopo sem a ação do administrador."""
    return _call(asnmap.lookup, body.query, _actor(request))


@router.get("/api/asnmap/suggestions")
def asnmap_suggestions(status: str | None = None):
    return {"suggestions": asnmap.suggestions(status)}


@router.post("/api/asnmap/suggestions/{sid}/accept")
def asnmap_accept(sid: str, body: AsnAccept, request: Request, x_admin_token: str | None = Header(default=None, alias="X-Admin-Token")):
    if not _admin_ok(request, x_admin_token):
        raise HTTPException(401, "Sessão administrativa (cofre) necessária para alterar o escopo autorizado.")
    return _call(asnmap.accept, sid, body.responsible, body.reference, body.valid_until, body.confirm_large, body.confirm_large_again,
                 body.note, _actor(request))


@router.post("/api/asnmap/suggestions/{sid}/dismiss")
def asnmap_dismiss(sid: str, request: Request):
    return _call(asnmap.dismiss, sid, _actor(request))


# ============================================================================ vulnx
class VulnxSettings(BaseModel):
    enrich_queue: bool | None = None


@router.get("/api/vulnx/status")
def vulnx_status():
    return vulnx.status()


@router.get("/api/vulnx/cve/{cve}")
def vulnx_cve(cve: str, request: Request):
    out = _call(vulnx.lookup, [cve])
    item = out["results"].get(cve.strip().upper())
    if not item:
        raise HTTPException(404, f"{cve.upper()} não encontrado pelo vulnx. " + "; ".join(out["notes"]))
    spiderfoot.audit("vulnx: consulta de CVE", cve.upper()[:30], "ok", "cache" if out["cached"] else "consulta", _actor(request))
    return {**item, "explain": vulnx.explain(item), "cached": bool(out["cached"]), "notes": out["notes"], "note": out["note"]}


@router.post("/api/vulnx/settings")
def vulnx_save_settings(body: VulnxSettings, request: Request):
    return _call(vulnx.save_settings, _dump(body), _actor(request))


# ============================================================================ notify
class NotifySettings(BaseModel):
    enabled: bool | None = None
    events: dict[str, bool] | None = None
    channels: dict[str, bool] | None = None
    rate_limit_per_hour: int | None = None
    smtp_server: str | None = Field(default=None, max_length=253)
    smtp_port: int | None = None
    smtp_from: str | None = Field(default=None, max_length=254)
    smtp_to: list[str] | None = Field(default=None, max_length=10)
    subject: str | None = Field(default=None, max_length=200)


class NotifyTest(BaseModel):
    channels: list[str] | None = Field(default=None, max_length=4)


@router.get("/api/notify/status")
def notify_status():
    return notify.status()


@router.post("/api/notify/settings")
def notify_save_settings(body: NotifySettings, request: Request):
    return _call(notify.save_settings, _dump(body), _actor(request))


@router.post("/api/notify/test")
def notify_test(body: NotifyTest, request: Request):
    """Mensagem de teste (administrador) para os canais escolhidos — sem informação sensível."""
    return _call(notify.send_test, body.channels, _actor(request))


@router.get("/api/notify/messages")
def notify_messages(limit: int = 100):
    return {"messages": notify.messages(limit)}
