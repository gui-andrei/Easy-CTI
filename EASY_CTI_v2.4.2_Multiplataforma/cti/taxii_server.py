"""Servidor TAXII 2.1 somente leitura (v2.4.0, etapa 3) — ver docs/TAXII.md.

* Recursos: discovery ``/taxii2/``, raiz de API ``/taxii2/cti/``, ``collections/``, ``collections/{id}/``,
  ``collections/{id}/objects/`` (com ``added_after``, ``limit``, ``next``, ``match[type]``, ``match[id]``),
  ``collections/{id}/objects/{object-id}/`` e ``collections/{id}/manifest/``. ``Content-Type:
  application/taxii+json;version=2.1``; cabeçalhos ``X-TAXII-Date-Added-First``/``-Last``. Nenhuma rota de escrita.
* **Desligado por padrão** (o administrador liga em 🔌 Integrações › 📤 Servidor TAXII).
* **Autenticação obrigatória** por *token* dedicado (``Authorization: Bearer …``), criado pelo administrador, guardado
  só como **SHA-256**, exibido uma única vez, com validade, revogação e **escopo por coleção**. A sessão do painel não
  vale aqui.
* **Regras de compartilhamento (TLP):** TLP:CLEAR e TLP:GREEN por padrão; TLP:AMBER e TLP:AMBER+STRICT somente se o
  administrador habilitar **na coleção**; **TLP:RED nunca**. Também filtra por tipo, exclui IOCs **vencidos pelo
  decaimento** e observáveis sem score de ameaça (ex.: ativos do próprio inventário), indicadores com ``valid_until``
  no passado, relações inferidas (salvo opção da coleção) e relações cujas pontas não sejam compartilháveis.
* ``date_added`` = ``modified`` do objeto na base local (documentado); paginação por cursor opaco (``next``).
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from .db import connection, utcnow
from .knowledge import stix

MEDIA = "application/taxii+json;version=2.1"
STIX_MEDIA = "application/stix+json;version=2.1"
API_ROOT = "cti"
NEVER = {"TLP:RED"}
BASE_TLPS = ("TLP:CLEAR", "TLP:GREEN")
AMBER_TLPS = ("TLP:AMBER", "TLP:AMBER+STRICT")
ALL_TYPES = ("indicator", "malware", "threat-actor", "intrusion-set", "campaign", "tool", "attack-pattern", "vulnerability",
             "identity", "report", "ipv4-addr", "ipv6-addr", "domain-name", "url", "file", "email-addr", "relationship", "sighting")
DEFAULT_TYPES = ("indicator", "malware", "threat-actor", "intrusion-set", "campaign", "tool", "vulnerability", "ipv4-addr",
                 "ipv6-addr", "domain-name", "url", "file", "email-addr", "relationship")
DECAY_SCO = ("ipv4-addr", "ipv6-addr", "domain-name", "url", "file", "email-addr")
SCHEMA = """
CREATE TABLE IF NOT EXISTS taxii_collections (id TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
 types_json TEXT NOT NULL, allow_amber INTEGER NOT NULL DEFAULT 0, include_inferred INTEGER NOT NULL DEFAULT 0,
 enabled INTEGER NOT NULL DEFAULT 1, created_by TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS taxii_tokens (id TEXT PRIMARY KEY, name TEXT NOT NULL, token_sha256 TEXT NOT NULL UNIQUE, prefix TEXT NOT NULL,
 collections_json TEXT NOT NULL, created_by TEXT, created_at TEXT NOT NULL, expires_at TEXT, revoked_at TEXT, last_used_at TEXT,
 last_ip TEXT, use_count INTEGER NOT NULL DEFAULT 0, objects_served INTEGER NOT NULL DEFAULT 0, last_collection TEXT);
CREATE TABLE IF NOT EXISTS taxii_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""
DEFAULT_COLLECTION = "8b0b8f2e-3c1a-4f0e-9d6a-2b7c0e5a1d01"
_rl_lock = threading.Lock()
_rl: dict[str, list[float]] = {}
RATE_PER_MIN = 120


class TaxiiHTTP(Exception):
    def __init__(self, status: int, title: str, description: str = "", headers: dict[str, str] | None = None):
        super().__init__(title)
        self.status, self.title, self.description, self.headers = status, title, description, headers or {}

    def body(self) -> dict[str, Any]:
        return {"title": self.title, "description": self.description, "http_status": str(self.status)}


def _conn():
    return connection()


def _init(c) -> None:
    c.executescript(SCHEMA)
    if not c.execute("SELECT 1 FROM taxii_collections LIMIT 1").fetchone() and not c.execute(
            "SELECT 1 FROM taxii_settings WHERE key='seeded'").fetchone():
        now = utcnow()
        c.execute("INSERT INTO taxii_collections(id,title,description,types_json,allow_amber,include_inferred,enabled,created_by,created_at,updated_at) "
                  "VALUES (?,?,?,?,0,0,1,'sistema',?,?)",
                  (DEFAULT_COLLECTION, "Indicadores compartilháveis (CLEAR/GREEN)",
                   "IOCs ativos (não vencidos) e contexto de ameaça com TLP:CLEAR ou TLP:GREEN.", json.dumps(list(DEFAULT_TYPES)), now, now))
        c.execute("INSERT OR REPLACE INTO taxii_settings(key,value) VALUES ('seeded','1')")


# ============================================================================ configuração
def settings() -> dict[str, Any]:
    with _conn() as c:
        _init(c)
        rows = {k: v for k, v in c.execute("SELECT key, value FROM taxii_settings")}
    return {"enabled": rows.get("enabled") == "1", "title": rows.get("title") or "CTI local — servidor TAXII 2.1 (somente leitura)"}


def set_enabled(enabled: bool) -> dict[str, Any]:
    with _conn() as c:
        _init(c)
        c.execute("INSERT OR REPLACE INTO taxii_settings(key,value) VALUES ('enabled',?)", ("1" if enabled else "0",))
    return settings()


def _coll_row(r) -> dict[str, Any]:
    d = dict(r)
    d["types"] = json.loads(d.pop("types_json"))
    d["allow_amber"], d["include_inferred"], d["enabled"] = bool(d["allow_amber"]), bool(d["include_inferred"]), bool(d["enabled"])
    d["tlps"] = list(BASE_TLPS) + (list(AMBER_TLPS) if d["allow_amber"] else [])
    return d


def collections() -> list[dict[str, Any]]:
    with _conn() as c:
        _init(c)
        return [_coll_row(r) for r in c.execute("SELECT * FROM taxii_collections ORDER BY created_at")]


def get_collection(cid: str) -> dict[str, Any]:
    with _conn() as c:
        _init(c)
        r = c.execute("SELECT * FROM taxii_collections WHERE id=?", (cid,)).fetchone()
    if not r:
        raise LookupError("Coleção não encontrada.")
    return _coll_row(r)


def save_collection(data: dict[str, Any], actor: str | None = None) -> dict[str, Any]:
    title = " ".join(str(data.get("title") or "").split())[:120]
    if not title:
        raise ValueError("Informe o título da coleção.")
    types = [t for t in (data.get("types") or DEFAULT_TYPES) if t in ALL_TYPES]
    if not types:
        raise ValueError("Escolha ao menos um tipo de objeto.")
    cid = data.get("id") or str(uuid.uuid4())
    now = utcnow()
    with _conn() as c:
        _init(c)
        vals = (title, " ".join(str(data.get("description") or "").split())[:500], json.dumps(types), int(bool(data.get("allow_amber"))),
                int(bool(data.get("include_inferred"))), int(bool(data.get("enabled", True))))
        if c.execute("SELECT 1 FROM taxii_collections WHERE id=?", (cid,)).fetchone():
            c.execute("UPDATE taxii_collections SET title=?, description=?, types_json=?, allow_amber=?, include_inferred=?, enabled=?, updated_at=? "
                      "WHERE id=?", (*vals, now, cid))
        else:
            c.execute("INSERT INTO taxii_collections(id,title,description,types_json,allow_amber,include_inferred,enabled,created_by,created_at,updated_at) "
                      "VALUES (?,?,?,?,?,?,?,?,?,?)", (cid, *vals, actor, now, now))
    return get_collection(cid)


def delete_collection(cid: str) -> dict[str, Any]:
    get_collection(cid)
    with _conn() as c:
        c.execute("DELETE FROM taxii_collections WHERE id=?", (cid,))
    return {"deleted": cid}


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _tok_row(r) -> dict[str, Any]:
    d = dict(r)
    d.pop("token_sha256", None)
    d["collections"] = json.loads(d.pop("collections_json"))
    now = datetime.now(timezone.utc).isoformat()
    d["state"] = "revogado" if d["revoked_at"] else "vencido" if d["expires_at"] and d["expires_at"] < now else "ativo"
    return d


def tokens() -> list[dict[str, Any]]:
    with _conn() as c:
        _init(c)
        return [_tok_row(r) for r in c.execute("SELECT * FROM taxii_tokens ORDER BY created_at DESC")]


def create_token(name: str, collection_ids: list[str], days: int = 90, actor: str | None = None) -> dict[str, Any]:
    name = " ".join(str(name or "").split())[:80]
    if not name:
        raise ValueError("Dê um nome ao token (ex.: “CTI da filial”).")
    known = {c["id"] for c in collections()}
    ids = [c for c in collection_ids or [] if c in known]
    if not ids:
        raise ValueError("Escolha ao menos uma coleção para o escopo do token.")
    if not 1 <= int(days) <= 365:
        raise ValueError("Validade entre 1 e 365 dias.")
    token = "ctitx_" + secrets.token_urlsafe(32)
    tid = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    with _conn() as c:
        _init(c)
        c.execute("INSERT INTO taxii_tokens(id,name,token_sha256,prefix,collections_json,created_by,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?)",
                  (tid, name, _hash(token), token[:12], json.dumps(ids), actor, now.isoformat(), (now + timedelta(days=int(days))).isoformat()))
    return {"id": tid, "name": name, "token": token, "prefix": token[:12], "collections": ids,
            "expires_at": (now + timedelta(days=int(days))).isoformat(),
            "aviso": "Copie agora: o token não será exibido de novo (só o SHA-256 fica guardado)."}


def revoke_token(tid: str) -> dict[str, Any]:
    with _conn() as c:
        _init(c)
        if not c.execute("SELECT 1 FROM taxii_tokens WHERE id=?", (tid,)).fetchone():
            raise LookupError("Token não encontrado.")
        c.execute("UPDATE taxii_tokens SET revoked_at=COALESCE(revoked_at, ?) WHERE id=?", (utcnow(), tid))
    return {"revoked": tid}


# ============================================================================ autenticação das requisições TAXII
def authenticate(authorization: str | None, client_ip: str = "") -> dict[str, Any]:
    if not settings()["enabled"]:
        raise TaxiiHTTP(404, "Servidor TAXII desligado", "O administrador não ligou o servidor TAXII desta instância.")
    auth = str(authorization or "")
    if not auth.lower().startswith("bearer ") or len(auth) < 20:
        raise TaxiiHTTP(401, "Autenticação necessária", "Envie Authorization: Bearer <token TAXII>.",
                        {"WWW-Authenticate": 'Bearer realm="CTI TAXII 2.1"'})
    digest = _hash(auth[7:].strip())
    with _conn() as c:
        _init(c)
        r = c.execute("SELECT * FROM taxii_tokens WHERE token_sha256=?", (digest,)).fetchone()
        if not r:
            raise TaxiiHTTP(401, "Token inválido", "", {"WWW-Authenticate": 'Bearer realm="CTI TAXII 2.1", error="invalid_token"'})
        tok = _tok_row(r)
        if tok["state"] != "ativo":
            raise TaxiiHTTP(401, f"Token {tok['state']}", "", {"WWW-Authenticate": 'Bearer realm="CTI TAXII 2.1", error="invalid_token"'})
        now = time.time()
        with _rl_lock:
            hits = [t for t in _rl.get(tok["id"], []) if now - t < 60]
            if len(hits) >= RATE_PER_MIN:
                raise TaxiiHTTP(429, "Limite de requisições atingido", f"Máximo de {RATE_PER_MIN} requisições por minuto por token.",
                                {"Retry-After": "60"})
            hits.append(now)
            _rl[tok["id"]] = hits
        c.execute("UPDATE taxii_tokens SET last_used_at=?, last_ip=?, use_count=use_count+1 WHERE id=?", (utcnow(), client_ip[:60], tok["id"]))
    return tok


def check_accept(accept: str | None) -> None:
    a = str(accept or "").lower()
    if a and not any(x in a for x in ("application/taxii+json", "*/*", "application/*", "application/json")):
        raise TaxiiHTTP(406, "Tipo de mídia não suportado", f"Use Accept: {MEDIA}.")


def _scoped(tok: dict[str, Any], cid: str) -> dict[str, Any]:
    if cid not in tok["collections"]:
        raise TaxiiHTTP(404, "Coleção não encontrada", "A coleção não existe ou está fora do escopo do token.")
    try:
        col = get_collection(cid)
    except LookupError:
        raise TaxiiHTTP(404, "Coleção não encontrada") from None
    if not col["enabled"]:
        raise TaxiiHTTP(404, "Coleção não encontrada", "Coleção desligada pelo administrador.")
    return col


# ============================================================================ recursos
def discovery(base: str) -> dict[str, Any]:
    st = settings()
    return {"title": st["title"], "description": "Servidor TAXII 2.1 somente leitura do CTI local. Autenticação por token dedicado.",
            "default": f"{base}/taxii2/{API_ROOT}/", "api_roots": [f"{base}/taxii2/{API_ROOT}/"]}


def api_root_info() -> dict[str, Any]:
    return {"title": "CTI local — raiz de API", "description": "Coleções filtradas por TLP e tipo; IOCs vencidos excluídos.",
            "versions": [MEDIA], "max_content_length": 10 * 1024 * 1024}


def _coll_resource(col: dict[str, Any]) -> dict[str, Any]:
    return {"id": col["id"], "title": col["title"], "description": col["description"], "can_read": True, "can_write": False,
            "media_types": [STIX_MEDIA]}


def list_collections(tok: dict[str, Any]) -> dict[str, Any]:
    return {"collections": [_coll_resource(c) for c in collections() if c["enabled"] and c["id"] in tok["collections"]]}


def collection(tok: dict[str, Any], cid: str) -> dict[str, Any]:
    return _coll_resource(_scoped(tok, cid))


def shareable(col: dict[str, Any], limit: int = 50000) -> list[dict[str, Any]]:
    """Objetos da coleção, já filtrados (TLP, tipo, decaimento, validade, inferências), ordenados por (modified, id)."""
    from .knowledge.decay import refresh
    try:
        refresh()
    except Exception:  # noqa: BLE001
        pass
    tlps = [t for t in col["tlps"] if t not in NEVER]
    types = set(col["types"])
    now = stix.now()
    with _conn() as c:
        c.executescript("CREATE TABLE IF NOT EXISTS ioc_decay (observable_id TEXT PRIMARY KEY, ioc_type TEXT NOT NULL, value TEXT NOT NULL,"
                        " original_score INTEGER NOT NULL, base_time TEXT NOT NULL, status TEXT NOT NULL, revived_count INTEGER NOT NULL DEFAULT 0,"
                        " last_revived_at TEXT, updated_at TEXT NOT NULL);")
        try:
            active = {r[0] for r in c.execute("SELECT observable_id FROM ioc_decay WHERE status='ativo'")}
        except Exception:  # noqa: BLE001
            active = set()
        q = ",".join("?" * len(tlps))
        objs: dict[str, dict[str, Any]] = {}
        obj_types = [t for t in types if t not in ("relationship", "sighting")] + ["indicator"]
        try:
            rows = c.execute(f"SELECT id, type, modified, data_json FROM kb_objects WHERE tlp IN ({q}) AND type IN ({','.join('?' * len(obj_types))}) "
                             f"LIMIT ?", (*tlps, *obj_types, limit)).fetchall()
        except Exception:  # noqa: BLE001 - base de conhecimento ainda vazia
            rows = []
        based: dict[str, str] = {}
        try:
            for src, tgt in c.execute("SELECT source_ref, target_ref FROM kb_relationships WHERE relationship_type='based-on'"):
                based[src] = tgt
        except Exception:  # noqa: BLE001
            pass
        for r in rows:
            t = r["type"]
            if t in DECAY_SCO and r["id"] not in active:
                continue
            data = json.loads(r["data_json"])
            if t == "indicator":
                if data.get("valid_until") and data["valid_until"] < now:
                    continue
                obs = based.get(r["id"])
                if obs and obs not in active:
                    continue
            objs[r["id"]] = {"id": r["id"], "type": t, "modified": r["modified"], "data": data}
        out = [o for o in objs.values() if o["type"] in types]
        shared = {o["id"] for o in out}
        if types & {"relationship", "sighting"}:
            rel_types = [t for t in ("relationship", "sighting") if t in types]
            try:
                rels = c.execute(f"SELECT id, type, modified, source_ref, target_ref, origin, data_json FROM kb_relationships WHERE tlp IN ({q}) "
                                 f"AND type IN ({','.join('?' * len(rel_types))}) LIMIT ?", (*tlps, *rel_types, limit)).fetchall()
            except Exception:  # noqa: BLE001
                rels = []
            for r in rels:
                data = json.loads(r["data_json"])
                if (r["origin"] == "inferencia" or data.get("x_cti_inferred")) and not col["include_inferred"]:
                    continue
                if r["type"] == "sighting":
                    if data.get("sighting_of_ref") not in shared:
                        continue
                    data = {k: v for k, v in data.items() if k not in ("where_sighted_refs", "x_cti_observable_ref", "x_cti_host",
                                                                       "x_cti_source", "description")}  # nunca expõe hosts internos
                elif r["source_ref"] not in shared or r["target_ref"] not in shared:
                    continue
                out.append({"id": r["id"], "type": r["type"], "modified": r["modified"], "data": data})
    out.sort(key=lambda o: (o["modified"] or "", o["id"]))
    return out


def _cursor(o: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps([o["modified"], o["id"]]).encode()).decode().rstrip("=")


def _decode(nxt: str) -> tuple[str, str]:
    try:
        m, i = json.loads(base64.urlsafe_b64decode(nxt + "=" * (-len(nxt) % 4)).decode())
        return str(m), str(i)
    except Exception:  # noqa: BLE001
        raise TaxiiHTTP(400, "Parâmetro next inválido") from None


def _page(tok: dict[str, Any], cid: str, q: dict[str, str]) -> tuple[list[dict[str, Any]], bool, str | None]:
    col = _scoped(tok, cid)
    items = shareable(col)
    aa = q.get("added_after")
    if aa:
        aa_ts = stix.ts(aa) if aa else None
        if not aa_ts:
            raise TaxiiHTTP(400, "added_after inválido", "Use o formato de data/hora RFC 3339 (ex.: 2026-12-01T00:00:00.000Z).")
        items = [o for o in items if (o["modified"] or "") > aa_ts]
    mt = q.get("match[type]")
    if mt:
        want = {t.strip() for t in mt.split(",") if t.strip()}
        items = [o for o in items if o["type"] in want]
    mid = q.get("match[id]")
    if mid:
        want = {t.strip() for t in mid.split(",") if t.strip()}
        items = [o for o in items if o["id"] in want]
    if q.get("next"):
        m, i = _decode(q["next"])
        items = [o for o in items if (o["modified"] or "", o["id"]) > (m, i)]
    try:
        limit = max(1, min(1000, int(q.get("limit") or 100)))
    except ValueError:
        raise TaxiiHTTP(400, "limit inválido") from None
    page, more = items[:limit], len(items) > limit
    return page, more, (_cursor(page[-1]) if more and page else None)


def _date_headers(page: list[dict[str, Any]]) -> dict[str, str]:
    if not page:
        return {}
    return {"X-TAXII-Date-Added-First": page[0]["modified"], "X-TAXII-Date-Added-Last": page[-1]["modified"]}


def _served(tok: dict[str, Any], cid: str, n: int) -> None:
    with _conn() as c:
        c.execute("UPDATE taxii_tokens SET objects_served=objects_served+?, last_collection=? WHERE id=?", (n, cid, tok["id"]))


def objects(tok: dict[str, Any], cid: str, q: dict[str, str]) -> tuple[dict[str, Any], dict[str, str]]:
    page, more, nxt = _page(tok, cid, q)
    env: dict[str, Any] = {"more": more, "objects": [o["data"] for o in page]}
    if nxt:
        env["next"] = nxt
    _served(tok, cid, len(page))
    return env, _date_headers(page)


def object_by_id(tok: dict[str, Any], cid: str, oid: str, q: dict[str, str]) -> tuple[dict[str, Any], dict[str, str]]:
    page, more, nxt = _page(tok, cid, {**q, "match[id]": oid})
    if not page:
        raise TaxiiHTTP(404, "Objeto não encontrado", "O objeto não existe nesta coleção ou não é compartilhável (TLP/decaimento).")
    _served(tok, cid, len(page))
    return {"more": False, "objects": [o["data"] for o in page]}, _date_headers(page)


def manifest(tok: dict[str, Any], cid: str, q: dict[str, str]) -> tuple[dict[str, Any], dict[str, str]]:
    page, more, nxt = _page(tok, cid, q)
    env: dict[str, Any] = {"more": more, "objects": [{"id": o["id"], "date_added": o["modified"], "version": o["data"].get("modified", o["modified"]),
                                                      "media_type": STIX_MEDIA} for o in page]}
    if nxt:
        env["next"] = nxt
    return env, _date_headers(page)


def preview(cid: str) -> dict[str, Any]:
    """Resumo do que a coleção compartilha (para o administrador conferir antes de emitir tokens)."""
    col = get_collection(cid)
    items = shareable(col)
    by_type: dict[str, int] = {}
    for o in items:
        by_type[o["type"]] = by_type.get(o["type"], 0) + 1
    return {"collection": col, "count": len(items), "by_type": by_type, "sample": [
        {"id": o["id"], "type": o["type"], "modified": o["modified"], "name": o["data"].get("name") or o["data"].get("value") or o["data"].get("pattern") or ""}
        for o in items[-15:]][::-1], "rules": "TLP:RED nunca; AMBER só com permissão na coleção; vencidos e sem score excluídos."}


def status() -> dict[str, Any]:
    toks = tokens()
    st = settings()
    active = [t for t in toks if t["state"] == "ativo"]
    last = max((t["last_used_at"] for t in toks if t.get("last_used_at")), default=None)
    return {**st, "api_root": f"/taxii2/{API_ROOT}/", "discovery": "/taxii2/", "collections": collections(), "tokens": toks,
            "active_tokens": len(active), "last_access": last, "all_types": list(ALL_TYPES), "media_type": MEDIA,
            "sync": [{"token": t["name"], "prefix": t["prefix"], "state": t["state"], "last_used_at": t["last_used_at"],
                      "use_count": t["use_count"], "objects_served": t["objects_served"], "last_collection": t["last_collection"]} for t in toks]}
