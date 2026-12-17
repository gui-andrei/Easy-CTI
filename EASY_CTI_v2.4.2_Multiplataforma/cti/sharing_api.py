"""Rotas da v2.4.0 (etapa 3): feeds (TAXII/RSS/CSV/JSON), servidor TAXII 2.1, CrowdStrike Falcon, Wazuh, fila de envio
e avistamentos. As permissões (administrador × analista) são aplicadas pelo middleware de ``cti.api``; o servidor
TAXII (``/taxii2/``) tem autenticação própria por token dedicado (a sessão do painel não vale lá)."""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field

from . import falcon, feeds, push_queue, sightings, spiderfoot, taxii_server, wazuh
from .egress import EgressError

router = APIRouter()


def _actor(request: Request) -> str | None:
    return (getattr(request.state, "user", None) or {}).get("username")


def _call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except (falcon.FalconError, wazuh.WazuhError) as exc:
        raise HTTPException(502, str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(409, str(exc)) from exc
    except (ValueError, EgressError) as exc:
        raise HTTPException(422, str(exc)) from exc


def _audit(request: Request, action: str, target: str | None, outcome: str, detail: Any = "") -> None:
    spiderfoot.audit(action, target, outcome, detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False)[:900], _actor(request))


def _dump(m: BaseModel) -> dict[str, Any]:
    return m.model_dump() if hasattr(m, "model_dump") else m.dict()


# ============================================================================ feeds
class FeedBody(BaseModel):
    id: str | None = None
    kind: str = Field(min_length=3, max_length=10)
    name: str = Field(min_length=1, max_length=120)
    url: str = Field(min_length=8, max_length=2000)
    enabled: bool = False
    interval_minutes: int = 360
    tlp: str = "TLP:AMBER"
    confidence: int = 50
    auth_kind: str = "none"
    secret_slot: str | None = None
    api_key_header: str | None = None
    api_root: str | None = None
    collection_id: str | None = None
    mapping: dict[str, Any] | None = None
    extract_iocs: bool = False


class DiscoverBody(BaseModel):
    url: str = Field(min_length=8, max_length=2000)
    auth_kind: str = "none"
    secret_slot: str | None = None
    api_key_header: str | None = None


class PreviewBody(BaseModel):
    kind: str
    mapping: dict[str, Any] | None = None
    sample: str | None = Field(default=None, max_length=200000)
    url: str | None = None
    confidence: int = 50


@router.get("/api/feeds")
def feeds_list():
    return {"feeds": feeds.list_feeds(), "status": feeds.status()}


@router.post("/api/feeds")
def feeds_save(body: FeedBody, request: Request):
    out = _call(feeds.save_feed, _dump(body), _actor(request))
    _audit(request, "feeds: salvar", out["name"], "ok", {"kind": out["kind"], "url": out["url"], "tlp": out["tlp"]})
    return out


@router.delete("/api/feeds/{feed_id}")
def feeds_delete(feed_id: str, request: Request):
    out = _call(feeds.delete_feed, feed_id)
    _audit(request, "feeds: remover configuração", feed_id, "ok")
    return out


@router.post("/api/feeds/{feed_id}/run")
def feeds_run(feed_id: str, request: Request):
    out = _call(feeds.run_feed, feed_id, f"manual ({_actor(request) or 'usuário'})")
    _audit(request, "feeds: importar agora", out.get("feed_name"), out["status"], {k: out[k] for k in ("created", "updated", "duplicates", "skipped")})
    return out


@router.post("/api/feeds/{feed_id}/test")
def feeds_test(feed_id: str, request: Request):
    f = _call(feeds.get_feed, feed_id)
    if f["kind"] == "taxii":
        out = _call(feeds.taxii_discover, f["url"], f["auth_kind"], f.get("secret_slot"), f.get("api_key_header") or "X-API-Key")
        res = {"ok": True, "kind": "taxii", "title": out["title"], "roots": len(out["roots"]),
               "collections": sum(len(r["collections"]) for r in out["roots"]), "detail": out}
    else:
        raw = _call(feeds._fetch, f, None)
        res = {"ok": True, "kind": f["kind"], "bytes": len(raw)}
    _audit(request, "feeds: testar conexão", f["name"], "ok")
    return res


@router.get("/api/feeds/{feed_id}/runs")
def feeds_runs(feed_id: str, limit: int = 50):
    return {"runs": feeds.runs(feed_id, limit)}


@router.get("/api/feeds/runs")
def feeds_all_runs(limit: int = 50):
    return {"runs": feeds.runs(None, limit)}


@router.get("/api/feeds/runs/{run_id}")
def feeds_run_detail(run_id: str):
    return _call(feeds.get_run, run_id)


@router.post("/api/feeds/taxii/discover")
def feeds_discover(body: DiscoverBody, request: Request):
    out = _call(feeds.taxii_discover, body.url, body.auth_kind, body.secret_slot, body.api_key_header or "X-API-Key")
    _audit(request, "feeds: descobrir TAXII", body.url[:200], "ok", {"roots": len(out["roots"])})
    return out


@router.post("/api/feeds/preview")
def feeds_preview(body: PreviewBody):
    return _call(feeds.preview, body.kind, body.mapping or {}, body.sample or "", body.url or "", body.confidence)


# ============================================================================ servidor TAXII — administração
class CollectionBody(BaseModel):
    id: str | None = None
    title: str = Field(min_length=1, max_length=120)
    description: str = ""
    types: list[str] | None = None
    allow_amber: bool = False
    include_inferred: bool = False
    enabled: bool = True


class TokenBody(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    collections: list[str]
    days: int = Field(default=90, ge=1, le=365)


class EnableBody(BaseModel):
    enabled: bool


@router.get("/api/taxii-server/status")
def taxii_admin_status():
    return taxii_server.status()


@router.post("/api/taxii-server/enabled")
def taxii_admin_enable(body: EnableBody, request: Request):
    out = taxii_server.set_enabled(body.enabled)
    _audit(request, f"servidor TAXII: {'ligar' if body.enabled else 'desligar'}", None, "ok")
    return out


@router.post("/api/taxii-server/collections")
def taxii_admin_collection(body: CollectionBody, request: Request):
    out = _call(taxii_server.save_collection, _dump(body), _actor(request))
    _audit(request, "servidor TAXII: coleção", out["title"], "ok", {"tlps": out["tlps"], "types": out["types"]})
    return out


@router.delete("/api/taxii-server/collections/{collection_id}")
def taxii_admin_collection_delete(collection_id: str, request: Request):
    out = _call(taxii_server.delete_collection, collection_id)
    _audit(request, "servidor TAXII: remover coleção", collection_id, "ok")
    return out


@router.get("/api/taxii-server/collections/{collection_id}/preview")
def taxii_admin_preview(collection_id: str):
    return _call(taxii_server.preview, collection_id)


@router.post("/api/taxii-server/tokens")
def taxii_admin_token(body: TokenBody, request: Request):
    out = _call(taxii_server.create_token, body.name, body.collections, body.days, _actor(request))
    _audit(request, "servidor TAXII: criar token", out["name"], "ok", {"prefix": out["prefix"], "collections": out["collections"]})
    return out


@router.post("/api/taxii-server/tokens/{token_id}/revoke")
def taxii_admin_revoke(token_id: str, request: Request):
    out = _call(taxii_server.revoke_token, token_id)
    _audit(request, "servidor TAXII: revogar token", token_id, "ok")
    return out


# ============================================================================ servidor TAXII 2.1 — protocolo (somente leitura)
def _taxii(request: Request, fn, *args):
    try:
        taxii_server.check_accept(request.headers.get("accept"))
        tok = taxii_server.authenticate(request.headers.get("authorization"), request.client.host if request.client else "")
        out = fn(tok, *args)
        body, headers = out if isinstance(out, tuple) else (out, {})
        return Response(content=json.dumps(body, ensure_ascii=False).encode("utf-8"), status_code=200, media_type=taxii_server.MEDIA,
                        headers=headers)
    except taxii_server.TaxiiHTTP as exc:
        return Response(content=json.dumps(exc.body(), ensure_ascii=False).encode("utf-8"), status_code=exc.status,
                        media_type=taxii_server.MEDIA, headers=exc.headers)


def _base(request: Request) -> str:
    host = request.headers.get("host") or "127.0.0.1:8000"
    proto = request.headers.get("x-forwarded-proto") or "https"
    return f"{proto}://{host}"


def _q(request: Request) -> dict[str, str]:
    return {k: str(v) for k, v in dict(request.query_params).items()}


@router.get("/taxii2/")
def taxii_discovery(request: Request):
    return _taxii(request, lambda tok: taxii_server.discovery(_base(request)))


@router.get("/taxii2/cti/")
def taxii_api_root(request: Request):
    return _taxii(request, lambda tok: taxii_server.api_root_info())


@router.get("/taxii2/cti/collections/")
def taxii_collections(request: Request):
    return _taxii(request, taxii_server.list_collections)


@router.get("/taxii2/cti/collections/{collection_id}/")
def taxii_collection(collection_id: str, request: Request):
    return _taxii(request, taxii_server.collection, collection_id)


@router.get("/taxii2/cti/collections/{collection_id}/objects/")
def taxii_objects(collection_id: str, request: Request):
    return _taxii(request, taxii_server.objects, collection_id, _q(request))


@router.get("/taxii2/cti/collections/{collection_id}/objects/{object_id}/")
def taxii_object(collection_id: str, object_id: str, request: Request):
    return _taxii(request, taxii_server.object_by_id, collection_id, object_id, _q(request))


@router.get("/taxii2/cti/collections/{collection_id}/manifest/")
def taxii_manifest(collection_id: str, request: Request):
    return _taxii(request, taxii_server.manifest, collection_id, _q(request))


# ============================================================================ CrowdStrike Falcon
class FalconSettingsBody(BaseModel):
    cloud: str | None = None
    default_action: str | None = None
    platforms: list[str] | None = None
    alerts_hours: int | None = None


class HoursBody(BaseModel):
    hours: int | None = Field(default=None, ge=1, le=168)


@router.get("/api/falcon/status")
def falcon_status():
    return falcon.status()


@router.post("/api/falcon/settings")
def falcon_settings(body: FalconSettingsBody, request: Request):
    out = _call(falcon.save_settings, {k: v for k, v in _dump(body).items() if v is not None})
    _audit(request, "falcon: configuração", None, "ok", {"cloud": out["cloud"]})
    return out


@router.post("/api/falcon/test")
def falcon_test(request: Request):
    try:
        out = _call(lambda: falcon.FalconClient().test())
    except HTTPException as exc:
        falcon.intstate.mark("falcon", "test", False, None, str(exc.detail))
        _audit(request, "falcon: testar conexão", None, "erro", str(exc.detail))
        raise
    falcon.intstate.mark("falcon", "test", True, {"indicators_total": out.get("indicators_total")})
    _audit(request, "falcon: testar conexão", None, "ok")
    return out


@router.post("/api/falcon/alerts/import")
def falcon_alerts(body: HoursBody, request: Request):
    try:
        out = _call(falcon.import_alerts, body.hours)
    except HTTPException as exc:
        falcon.intstate.mark("falcon", "alerts", False, None, str(exc.detail))
        raise
    _audit(request, "falcon: importar alertas", None, "ok", {k: out[k] for k in ("alerts", "sightings", "unknown")})
    return out


# ============================================================================ Wazuh
class WazuhSettingsBody(BaseModel):
    api_url: str | None = None
    indexer_url: str | None = None
    index_pattern: str | None = None
    alerts_hours: int | None = None
    list_prefix: str | None = None


class RestartBody(BaseModel):
    confirm: str = ""


@router.get("/api/wazuh/status")
def wazuh_status():
    return wazuh.status()


@router.post("/api/wazuh/settings")
def wazuh_settings(body: WazuhSettingsBody, request: Request):
    out = _call(wazuh.save_settings, {k: v for k, v in _dump(body).items() if v is not None})
    _audit(request, "wazuh: configuração", None, "ok", {"api_url": out["api_url"], "indexer_url": out["indexer_url"]})
    return out


@router.post("/api/wazuh/test")
def wazuh_test(request: Request):
    res: dict[str, Any] = {}
    for name, fn in (("api", lambda: wazuh.WazuhAPI().test()), ("indexer", lambda: wazuh.WazuhIndexer().test())):
        try:
            res[name] = fn()
        except (wazuh.WazuhError, EgressError, ValueError) as exc:
            res[name] = {"ok": False, "error": str(exc)}
    ok = all(v.get("ok") for v in res.values())
    wazuh.intstate.mark("wazuh", "test", ok, {k: v.get("ok") for k, v in res.items()},
                        None if ok else "; ".join(f"{k}: {v.get('error')}" for k, v in res.items() if not v.get("ok"))[:300])
    _audit(request, "wazuh: testar conexão", None, "ok" if ok else "erro")
    return {"ok": ok, **res}


@router.post("/api/wazuh/alerts/import")
def wazuh_alerts(body: HoursBody, request: Request):
    try:
        out = _call(wazuh.import_alerts, body.hours)
    except HTTPException as exc:
        wazuh.intstate.mark("wazuh", "alerts", False, None, str(exc.detail))
        raise
    _audit(request, "wazuh: importar alertas (indexador, somente leitura)", None, "ok", {k: out.get(k) for k in ("alerts", "sightings", "unknown")})
    return out


@router.get("/api/wazuh/rules-guide")
def wazuh_rules_guide():
    return wazuh.rules_guide()


@router.post("/api/wazuh/restart")
def wazuh_restart(body: RestartBody, request: Request):
    if body.confirm.strip().upper() != "REINICIAR":
        raise HTTPException(422, "Digite REINICIAR para confirmar o reinício do manager do Wazuh.")
    out = _call(wazuh.restart_manager)
    _audit(request, "wazuh: reiniciar manager (confirmado)", None, "ok")
    return out


# ============================================================================ fila de envio
class ProposeBody(BaseModel):
    target: str
    observable_ids: list[str]
    action: str = ""
    reason: str = ""


class DecisionBody(BaseModel):
    confirm_prevent: bool = False
    note: str = ""


class TargetBody(BaseModel):
    target: str
    ids: list[int] | None = None


@router.get("/api/push/queue")
def push_list(target: str | None = None, status: str | None = None, limit: int = 500):
    return _call(push_queue.listing, target, status, limit)


@router.get("/api/push/candidates")
def push_candidates(target: str):
    return _call(push_queue.candidates, target)


@router.post("/api/push/propose")
def push_propose(body: ProposeBody, request: Request):
    out = _call(push_queue.propose, body.target, body.observable_ids, body.action, _actor(request), body.reason)
    _audit(request, f"fila de envio: propor ({body.target})", None, "ok", {"created": len(out["created"]), "skipped": len(out["skipped"]),
                                                                          "action": body.action})
    return out


@router.post("/api/push/{item_id}/approve")
def push_approve(item_id: int, body: DecisionBody, request: Request):
    out = _call(push_queue.approve, item_id, _actor(request), body.confirm_prevent, body.note)
    _audit(request, f"fila de envio: aprovar ({out['target']}, {out['action']})", out["value"], "ok")
    return out


@router.post("/api/push/{item_id}/reject")
def push_reject(item_id: int, body: DecisionBody, request: Request):
    out = _call(push_queue.reject, item_id, _actor(request), body.note)
    _audit(request, f"fila de envio: rejeitar ({out['target']})", out["value"], "ok")
    return out


@router.post("/api/push/dry-run")
def push_dry_run(body: TargetBody):
    return _call(push_queue.dry_run, body.target, body.ids)


@router.post("/api/push/send")
def push_send(body: TargetBody, request: Request):
    out = _call(push_queue.send, body.target, _actor(request))
    _audit(request, f"fila de envio: enviar aprovados ({body.target})", None, "ok" if not out["failed"] else "parcial",
           {"sent": out["sent"], "failed": out["failed"]})
    return out


@router.post("/api/push/expiry-review")
def push_expiry(request: Request):
    out = _call(push_queue.expiry_review, _actor(request))
    _audit(request, "fila de envio: revisar validade (propostas)", None, "ok", {k: len(v) for k, v in out.items() if isinstance(v, list)})
    return out


# ============================================================================ avistamentos e visão geral
@router.get("/api/sightings")
def sightings_list(source: str | None = None, limit: int = 200):
    return sightings.listing(source, limit)


@router.get("/api/integrations/overview")
def integrations_overview():
    fs = feeds.status()
    ts = taxii_server.status()
    q = push_queue.listing(None, None, 1)
    return {"feeds": fs, "taxii_server": {k: ts[k] for k in ("enabled", "active_tokens", "last_access", "api_root")} | {"collections": len(ts["collections"])},
            "falcon": falcon.status(), "wazuh": wazuh.status(), "queue": q["counts"], "sightings": sightings.listing(None, 2000)["by_source"]}
