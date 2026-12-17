"""Feeds de importação (v2.4.0, etapa 3) — TAXII 2.1, RSS/Atom, CSV e JSON — ver docs/TAXII.md.

* Cada feed tem URL **fixa** (validada pela política de saída ``cti.egress``), TLP padrão, confiança (padrão e teto),
  intervalo de importação agendada e credencial opcional num *slot* do cofre (``FEED_CREDENTIAL_1`` … ``_6``).
* A importação grava na base de conhecimento STIX (funciona com SQLite e com Elasticsearch/OpenSearch, pois o
  outbox espelha as tabelas ``kb_*``), com **deduplicação pelo id STIX** (objeto igual ou mais antigo = duplicado) e
  um **relatório de proveniência por importação** (objeto ``report`` STIX + linha em ``feed_runs`` com contagens).
* Conteúdo de terceiros é tratado como não confiável: propriedades internas ``x_cti_*`` recebidas são descartadas,
  textos são aparados, tipos fora do modelo são ignorados (e contados), limites de objetos por execução.
* Configuração, execuções e cursores ficam sempre no SQLite local (dados operacionais, como usuários e cofre).
"""
from __future__ import annotations

import csv
import io
import json
import logging
import os
import re
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from . import egress
from .db import connection, utcnow
from .knowledge import stix
from .knowledge.store import SOURCES, kb
from .normalization import extract_iocs, normalize

log = logging.getLogger("cti.feeds")
KINDS = {"taxii": "TAXII 2.1", "rss": "RSS/Atom", "csv": "CSV de IOCs", "json": "JSON de IOCs"}
AUTH_KINDS = ("none", "basic", "apikey", "bearer")
SLOTS = tuple(f"FEED_CREDENTIAL_{i}" for i in range(1, 7))
TLPS = ("TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED")
IOC_TYPES = {"auto": None, "ip": "ip", "ipv4": "ipv4", "ipv6": "ipv6", "domain": "domain", "dominio": "domain", "url": "url",
             "md5": "md5", "sha1": "sha1", "sha256": "sha256", "hash": "hash", "email": "email", "e-mail": "email"}
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
PATTERN_RE = re.compile(r"^\[\s*(ipv4-addr|ipv6-addr|domain-name|url|email-addr):value\s*=\s*'((?:[^'\\]|\\.){1,2048})'\s*\]$")
HASH_PATTERN_RE = re.compile(r"^\[\s*file:hashes\.(?:'([A-Za-z0-9-]+)'|([A-Za-z0-9-]+))\s*=\s*'([0-9a-fA-F]{32,64})'\s*\]$")
SCO_TO_IOC = {"ipv4-addr": "ipv4", "ipv6-addr": "ipv6", "domain-name": "domain", "url": "url", "email-addr": "email"}
IMPORT_TYPES = stix.SDO_TYPES | stix.SCO_TYPES | {"relationship"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS feeds (id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, url TEXT NOT NULL,
 enabled INTEGER NOT NULL DEFAULT 0, interval_minutes INTEGER NOT NULL DEFAULT 360, tlp TEXT NOT NULL, confidence INTEGER NOT NULL,
 auth_kind TEXT NOT NULL DEFAULT 'none', secret_slot TEXT, api_key_header TEXT, api_root TEXT, collection_id TEXT,
 mapping_json TEXT NOT NULL DEFAULT '{}', extract_iocs INTEGER NOT NULL DEFAULT 0, cursor TEXT, last_run_at TEXT,
 last_status TEXT, last_error TEXT, last_counts TEXT, created_by TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS feed_runs (id TEXT PRIMARY KEY, feed_id TEXT NOT NULL, trigger TEXT NOT NULL, started_at TEXT NOT NULL,
 finished_at TEXT, status TEXT NOT NULL, fetched INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL DEFAULT 0,
 updated INTEGER NOT NULL DEFAULT 0, duplicates INTEGER NOT NULL DEFAULT 0, skipped INTEGER NOT NULL DEFAULT 0,
 pages INTEGER NOT NULL DEFAULT 0, report_id TEXT, cursor_before TEXT, cursor_after TEXT, detail_json TEXT, error TEXT);
CREATE INDEX IF NOT EXISTS feed_runs_feed ON feed_runs(feed_id, started_at);
"""
_lock = threading.Lock()
_running: set[str] = set()


def _int_env(name: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(os.getenv(name, str(default)))))
    except ValueError:
        return default


def max_objects() -> int:
    return _int_env("CTI_FEED_MAX_OBJECTS", 5000, 10, 100000)


def _conn():
    c = connection()
    return c


def _clean(text: Any, size: int = 500) -> str:
    s = re.sub(r"<[^>]{0,500}>", " ", str(text or ""))
    return re.sub(r"\s+", " ", s).strip()[:size]


def _row(r) -> dict[str, Any]:
    d = dict(r)
    d["enabled"] = bool(d["enabled"])
    d["extract_iocs"] = bool(d.get("extract_iocs"))
    d["mapping"] = json.loads(d.pop("mapping_json") or "{}")
    d["last_counts"] = json.loads(d["last_counts"]) if d.get("last_counts") else None
    d["kind_label"] = KINDS.get(d["kind"], d["kind"])
    d["has_credential"] = bool(d.get("secret_slot"))
    return d


# ============================================================================ configuração
def list_feeds() -> list[dict[str, Any]]:
    with _conn() as c:
        c.executescript(SCHEMA)
        return [_row(r) for r in c.execute("SELECT * FROM feeds ORDER BY name")]


def get_feed(fid: str) -> dict[str, Any]:
    with _conn() as c:
        c.executescript(SCHEMA)
        r = c.execute("SELECT * FROM feeds WHERE id=?", (fid,)).fetchone()
    if not r:
        raise LookupError("Feed não encontrado.")
    return _row(r)


def _validate_mapping(kind: str, mapping: dict[str, Any]) -> dict[str, Any]:
    if kind not in ("csv", "json"):
        return {}
    m = {k: str(v)[:100] for k, v in (mapping or {}).items() if k in ("value", "type", "type_fixed", "confidence", "first_seen",
                                                                        "last_seen", "description", "delimiter", "json_path") and v not in (None, "")}
    if not m.get("value"):
        raise ValueError("Mapeamento: informe a coluna/campo do valor do IOC.")
    if m.get("type_fixed", "auto") not in IOC_TYPES:
        raise ValueError("Mapeamento: tipo fixo inválido.")
    if kind == "csv" and m.get("delimiter", ",") not in (",", ";", "\t", "\\t", "|"):
        raise ValueError("Mapeamento: delimitador deve ser vírgula, ponto e vírgula, tabulação ou barra vertical.")
    return m


def save_feed(data: dict[str, Any], actor: str | None = None) -> dict[str, Any]:
    kind = str(data.get("kind") or "").lower()
    if kind not in KINDS:
        raise ValueError("Tipo de feed inválido (taxii, rss, csv ou json).")
    name = _clean(data.get("name"), 120)
    if not name:
        raise ValueError("Informe um nome para o feed.")
    url = egress.validate_url(data.get("url") or "")
    tlp = str(data.get("tlp") or "TLP:AMBER").upper()
    if tlp not in TLPS:
        raise ValueError("TLP inválido.")
    conf = int(data.get("confidence") if data.get("confidence") is not None else 50)
    if not 0 <= conf <= 100:
        raise ValueError("Confiança deve ficar entre 0 e 100.")
    interval = int(data.get("interval_minutes") if data.get("interval_minutes") is not None else 360)
    if interval and not 15 <= interval <= 10080:
        raise ValueError("Intervalo deve ficar entre 15 minutos e 7 dias (0 = só manual).")
    auth_kind = str(data.get("auth_kind") or "none")
    if auth_kind not in AUTH_KINDS:
        raise ValueError("Autenticação inválida (none, basic, apikey ou bearer).")
    slot = data.get("secret_slot") or None
    if auth_kind != "none" and slot not in SLOTS:
        raise ValueError("Escolha o slot do cofre com a credencial (FEED_CREDENTIAL_1 a _6).")
    header = str(data.get("api_key_header") or "X-API-Key")[:60]
    if not re.fullmatch(r"[A-Za-z0-9-]{1,60}", header):
        raise ValueError("Nome do cabeçalho da API key inválido.")
    api_root = data.get("api_root") or None
    coll = str(data.get("collection_id") or "")[:100] or None
    if kind == "taxii":
        if api_root:
            egress.validate_url(api_root, check_dns=False)
            if not egress.same_origin(url, api_root):
                raise ValueError("A raiz de API deve estar na mesma origem da URL de discovery.")
        if not coll or not re.fullmatch(r"[A-Za-z0-9._:-]{1,100}", coll):
            raise ValueError("Informe o id da coleção TAXII (use “Descobrir coleções”).")
    mapping = _validate_mapping(kind, data.get("mapping") or {})
    fid = data.get("id") or str(uuid.uuid4())
    now = utcnow()
    with _conn() as c:
        c.executescript(SCHEMA)
        exists = c.execute("SELECT 1 FROM feeds WHERE id=?", (fid,)).fetchone()
        if exists:
            c.execute("UPDATE feeds SET kind=?, name=?, url=?, enabled=?, interval_minutes=?, tlp=?, confidence=?, auth_kind=?, secret_slot=?, "
                      "api_key_header=?, api_root=?, collection_id=?, mapping_json=?, extract_iocs=?, updated_at=? WHERE id=?",
                      (kind, name, url, int(bool(data.get("enabled"))), interval, tlp, conf, auth_kind, slot if auth_kind != "none" else None,
                       header, api_root, coll, json.dumps(mapping), int(bool(data.get("extract_iocs"))), now, fid))
        else:
            c.execute("INSERT INTO feeds(id,kind,name,url,enabled,interval_minutes,tlp,confidence,auth_kind,secret_slot,api_key_header,api_root,"
                      "collection_id,mapping_json,extract_iocs,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (fid, kind, name, url, int(bool(data.get("enabled"))), interval, tlp, conf, auth_kind,
                       slot if auth_kind != "none" else None, header, api_root, coll, json.dumps(mapping),
                       int(bool(data.get("extract_iocs"))), actor, now, now))
    return get_feed(fid)


def delete_feed(fid: str) -> dict[str, Any]:
    """Remove só a configuração do feed. Os objetos já importados e o histórico de execuções são preservados."""
    get_feed(fid)
    with _conn() as c:
        c.execute("DELETE FROM feeds WHERE id=?", (fid,))
    return {"deleted": fid, "kept": "objetos importados e relatórios de proveniência preservados"}


def _secret(feed: dict[str, Any]) -> str:
    if feed.get("auth_kind", "none") == "none":
        return ""
    from .vault import get_runtime_secret, is_unlocked
    if not is_unlocked():
        raise PermissionError("Cofre bloqueado: abra o cofre (Configurações) para usar a credencial do feed.")
    s = get_runtime_secret(feed.get("secret_slot") or "")
    if not s:
        raise PermissionError(f"Credencial do feed ausente no cofre ({feed.get('secret_slot')}).")
    return s


# ============================================================================ TAXII: descoberta
def taxii_discover(url: str, auth_kind: str = "none", secret_slot: str | None = None, api_key_header: str = "X-API-Key",
                   session=None) -> dict[str, Any]:
    from .taxii_client import TaxiiClient, TaxiiError
    egress.validate_url(url)
    secret = _secret({"auth_kind": auth_kind, "secret_slot": secret_slot})
    cl = TaxiiClient(url, auth_kind, secret, api_key_header, session=session)
    try:
        disc = cl.discovery()
        roots = []
        for root in disc["api_roots"][:10]:
            info = cl.api_root(root)
            roots.append({"url": root, **info, "collections": cl.collections(root)})
    except TaxiiError as exc:
        raise ValueError(str(exc)) from None
    return {**disc, "roots": roots}


# ============================================================================ importação
def _register_source(feed: dict[str, Any]) -> str:
    key = f"feed:{feed['id']}"
    SOURCES[key] = {"name": f"Feed externo — {feed['name']}"[:200], "group": key, "class": "organization"}
    return key


def _tlp_of(obj: dict[str, Any], default: str) -> str:
    for ref in obj.get("object_marking_refs") or []:
        if ref in stix.TLP_BY_ID:
            return stix.TLP_BY_ID[ref]
    return default


def _conf(value: Any, feed_conf: int) -> int:
    try:
        v = int(value)
    except (TypeError, ValueError):
        return feed_conf
    return max(0, min(feed_conf, v))


def _set_obs_meta(s, oid: str, conf: int, tlp: str, new: bool) -> None:
    row = s.c.execute("SELECT confidence, data_json FROM kb_objects WHERE id=?", (oid,)).fetchone()
    if not row:
        return
    if (row[0] or 0) < conf:
        s.c.execute("UPDATE kb_objects SET confidence=? WHERE id=?", (conf, oid))
    if new and tlp in stix.TLP:
        data = json.loads(row[1])
        data["object_marking_refs"] = [stix.TLP[tlp]]
        s.c.execute("UPDATE kb_objects SET tlp=?, data_json=? WHERE id=?", (tlp, json.dumps(data, ensure_ascii=False), oid))


def _ioc(s, ioc_type: str, value: str, conf: int, tlp: str, origin: str, rep: str, first_seen=None, last_seen=None,
         evidence: str = "") -> tuple[str, bool]:
    sco_type, props = stix.sco_props(ioc_type, value)
    alias = f"hash:{next(iter(props['hashes'].values()))}" if sco_type == "file" else f"value:{sco_type}:{str(props['value']).lower()}"
    new = s.find_alias(alias) is None
    oid = s.observable(ioc_type, value, first_seen=first_seen, last_seen=last_seen or stix.now(), origin=origin)
    _set_obs_meta(s, oid, conf, tlp, new)
    s.link(rep, oid, conf, evidence[:300])
    return oid, new


def _pattern_ioc(pattern: str) -> tuple[str, str] | None:
    p = str(pattern or "").strip()
    m = PATTERN_RE.match(p)
    if m:
        return SCO_TO_IOC[m.group(1)], m.group(2).replace("\\'", "'")
    m = HASH_PATTERN_RE.match(p)
    if m:
        algo = (m.group(1) or m.group(2) or "").upper().replace("SHA256", "SHA-256").replace("SHA1", "SHA-1")
        h = m.group(3).lower()
        t = {"MD5": "md5", "SHA-1": "sha1", "SHA-256": "sha256"}.get(algo)
        if t and len(h) == {"md5": 32, "sha1": 40, "sha256": 64}[t]:
            return t, h
    return None


class _Counter:
    def __init__(self):
        self.fetched = self.created = self.updated = self.duplicates = self.skipped = 0
        self.reasons: dict[str, int] = {}
        self.types: dict[str, int] = {}
        self.samples: list[str] = []

    def skip(self, reason: str) -> None:
        self.skipped += 1
        self.reasons[reason] = self.reasons.get(reason, 0) + 1

    def ok(self, oid: str, t: str, created: bool) -> None:
        if created:
            self.created += 1
        else:
            self.updated += 1
        self.types[t] = self.types.get(t, 0) + 1
        if len(self.samples) < 50:
            self.samples.append(oid)

    def summary(self) -> dict[str, Any]:
        return {"fetched": self.fetched, "created": self.created, "updated": self.updated, "duplicates": self.duplicates,
                "skipped": self.skipped}


def _import_stix(s, objs: list[dict[str, Any]], feed: dict[str, Any], rep: str, cnt: _Counter, origin: str) -> None:
    tlp_default, fconf = feed["tlp"], int(feed["confidence"])
    creator = s.source_identity(origin)
    rels = []
    for raw in objs:
        cnt.fetched += 1
        if cnt.created + cnt.updated + cnt.duplicates >= max_objects():
            cnt.skip("limite de objetos por execução")
            continue
        t = raw.get("type")
        if t == "relationship":
            rels.append(raw)
            continue
        if t in ("marking-definition", "extension-definition", "language-content"):
            cnt.skip("marcação/extensão (não importada)")
            continue
        if t not in IMPORT_TYPES:
            cnt.skip(f"tipo não suportado: {str(t)[:40]}")
            continue
        obj = {k: v for k, v in raw.items() if not str(k).startswith("x_cti_")}
        obj["spec_version"] = "2.1"
        tlp = _tlp_of(raw, tlp_default)
        conf = _conf(raw.get("confidence"), fconf)
        if t in stix.SCO_TYPES and t != "software":
            try:
                if t == "file":
                    hashes = {k.upper(): str(v).lower() for k, v in (raw.get("hashes") or {}).items()}
                    h = hashes.get("SHA-256") or hashes.get("SHA-1") or hashes.get("MD5")
                    ioc_type = {64: "sha256", 40: "sha1", 32: "md5"}[len(h)]
                    value = h
                else:
                    ioc_type, value = SCO_TO_IOC[t], normalize(str(raw.get("value"))).value if t != "email-addr" else str(raw.get("value"))
                oid, new = _ioc(s, ioc_type, value, conf, tlp, origin, rep, evidence=f"objeto {raw.get('id')} do feed")
                cnt.ok(oid, t, new)
            except (KeyError, TypeError, ValueError):
                cnt.skip("observável inválido")
            continue
        for f in ("name", "description"):
            if f in obj and isinstance(obj[f], str):
                obj[f] = _clean(obj[f], 300 if f == "name" else 2000)
        errs = stix.validate_object(obj)
        if errs:
            cnt.skip("objeto STIX inválido")
            continue
        old = s.get_raw(obj["id"])
        if old and str(old.get("modified") or "") >= str(obj.get("modified") or ""):
            cnt.duplicates += 1
            s.link(rep, obj["id"], conf, "objeto já presente (duplicado pelo id STIX)")
            continue
        if obj.get("created_by_ref") and obj["created_by_ref"] != creator:
            obj["x_cti_original_created_by"] = obj["created_by_ref"]
        obj["created_by_ref"] = creator
        obj["x_cti_feed"] = feed["name"][:120]
        if "confidence" in obj:
            obj["confidence"] = conf
        oid = s.upsert_object(obj, origin=origin, confidence=conf, tlp=tlp)
        s.link(rep, oid, conf, f"importado do feed {feed['name']}"[:300])
        cnt.ok(oid, t, old is None)
        if t == "indicator":
            pi = _pattern_ioc(obj.get("pattern", "")) if obj.get("pattern_type", "stix") == "stix" else None
            if pi:
                try:
                    obs, _new = _ioc(s, pi[0], pi[1], conf, tlp, origin, rep, first_seen=obj.get("valid_from"),
                                     last_seen=obj.get("modified"), evidence="observável do padrão do indicador")
                    s.relate(oid, "based-on", obs, rep, conf, "padrão STIX do indicador importado", origin, creator, tlp=tlp)
                except ValueError:
                    pass
    for raw in rels:
        rt = raw.get("relationship_type")
        if rt not in stix.REL_TYPES:
            cnt.skip(f"relação não suportada: {str(rt)[:30]}")
            continue
        src, tgt = raw.get("source_ref"), raw.get("target_ref")
        if not (isinstance(src, str) and isinstance(tgt, str) and s.get_raw(src) and s.get_raw(tgt)) or src == tgt:
            cnt.skip("relação com objeto ausente")
            continue
        rid = raw.get("id") if isinstance(raw.get("id"), str) and stix.ID_RE.match(raw["id"]) else None
        old = s.get_raw(rid) if rid else None
        if old and str(old.get("modified") or "") >= str(raw.get("modified") or ""):
            cnt.duplicates += 1
            continue
        conf = _conf(raw.get("confidence"), fconf)
        rid = s.relate(src, rt, tgt, rep, conf, f"relação importada do feed {feed['name']}"[:300], origin, creator,
                       tlp=_tlp_of(raw, tlp_default), rid=rid)
        cnt.ok(rid, "relationship", old is None)


def _taxii_fetch(feed, session) -> tuple[list[dict[str, Any]], int, str | None]:
    """Baixa as páginas ANTES de abrir a transação de escrita (nenhuma chamada de rede segura o banco)."""
    from .taxii_client import TaxiiClient, TaxiiError
    cl = TaxiiClient(feed["url"], feed["auth_kind"], _secret(feed), feed.get("api_key_header") or "X-API-Key", session=session,
                     max_pages=_int_env("CTI_TAXII_MAX_PAGES", 50, 1, 1000))
    root = feed.get("api_root")
    try:
        if not root:
            disc = cl.discovery()
            root = disc.get("default") or (disc["api_roots"][0] if disc["api_roots"] else None)
            if not root or not egress.same_origin(feed["url"], root):
                raise ValueError("O discovery não indicou uma raiz de API na mesma origem.")
        cursor = feed.get("cursor")
        newest, objs = cursor, []
        for page in cl.objects(root, feed["collection_id"], added_after=cursor):
            objs += page["objects"]
            for o in page["objects"]:
                da = o.get("date_added") if isinstance(o.get("date_added"), str) else None
                if da and (not newest or da > newest):
                    newest = da
            last = page.get("date_added_last")
            if last and (not newest or last > newest):
                newest = last
            if len(objs) >= max_objects() * 2:
                break
    except TaxiiError as exc:
        raise ValueError(str(exc)) from None
    return objs, cl.pages, newest


def _fetch(feed, session) -> bytes:
    secret = _secret(feed)
    headers = {}
    auth = None
    if feed["auth_kind"] == "basic" and secret:
        u, _, p = secret.partition(":")
        auth = (u, p)
    elif feed["auth_kind"] == "bearer" and secret:
        headers["Authorization"] = "Bearer " + secret
    elif feed["auth_kind"] == "apikey" and secret:
        headers[feed.get("api_key_header") or "X-API-Key"] = secret
    try:
        r = egress.request("GET", feed["url"], session=session, headers=headers, auth=auth, secrets=(secret,))
    except egress.EgressError as exc:
        raise ValueError(str(exc)) from None
    if r.status_code in (401, 403):
        raise ValueError(f"Feed recusou a autenticação (HTTP {r.status_code}).")
    if r.status_code >= 400:
        raise ValueError(f"Feed respondeu HTTP {r.status_code}.")
    return r.content


def _rss(s, feed, raw: bytes, rep, cnt, origin) -> None:
    from .news import parse_feed
    try:
        items = parse_feed(raw)
    except Exception as exc:  # noqa: BLE001 - XML inválido/recusado
        raise ValueError(f"RSS/Atom inválido: {str(exc)[:120]}") from None
    conf, tlp = int(feed["confidence"]), feed["tlp"]
    for it in items[:max_objects()]:
        cnt.fetched += 1
        title = _clean(it.get("title"), 300)
        if not title:
            cnt.skip("item sem título")
            continue
        link = it.get("link") if str(it.get("link") or "").startswith("https://") else None
        rid = stix.stable_id("report", "rss", feed["id"], link or title)
        if s.get_raw(rid):
            cnt.duplicates += 1
            continue
        summary = _clean(it.get("summary"), 2000)
        refs = [{"source_name": feed["name"][:100], "url": link}] if link else None
        oid = s.report(("rss", feed["id"], link or title), title, origin, it.get("published"), confidence=conf, description=summary,
                       external_references=refs, tlp=tlp, origin=origin)
        s.link(rep, oid, conf, "item do feed RSS/Atom")
        cnt.ok(oid, "report", True)
        if feed.get("extract_iocs"):
            for ioc in extract_iocs(f"{title} {summary}")[:50]:
                if ioc.type in stix.IOC_TO_SCO:
                    try:
                        obs, new = _ioc(s, ioc.type, ioc.value, min(conf, 40), tlp, origin, oid, evidence="IOC citado no item do feed")
                        s.link(rep, obs, min(conf, 40), "IOC extraído do texto do feed")
                        cnt.ok(obs, stix.IOC_TO_SCO[ioc.type], new)
                    except ValueError:
                        cnt.skip("IOC citado inválido")


def _records(kind: str, raw: bytes, mapping: dict[str, Any]) -> list[dict[str, Any]]:
    text = raw.decode("utf-8-sig", errors="replace")
    if kind == "csv":
        lines = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
        delim = mapping.get("delimiter", ",")
        return [dict(r) for r in csv.DictReader(io.StringIO("\n".join(lines)), delimiter="\t" if delim == "\\t" else delim)]
    try:
        data = json.loads(text)
    except ValueError:
        raise ValueError("JSON inválido no feed.") from None
    path = mapping.get("json_path") or ""
    for part in [p for p in path.split(".") if p]:
        if not isinstance(data, dict) or part not in data:
            raise ValueError(f"Caminho JSON “{path}” não encontrado.")
        data = data[part]
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        raise ValueError("O caminho JSON deve apontar para uma lista de registros.")
    return [r if isinstance(r, dict) else {"value": r} for r in data]


def _field(rec: dict[str, Any], name: str | None) -> Any:
    if not name:
        return None
    cur: Any = rec
    for part in name.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def map_record(rec: dict[str, Any], mapping: dict[str, Any], feed_conf: int) -> dict[str, Any]:
    """Aplica o mapeamento coluna → tipo/valor/confiança/first_seen a um registro. Lança ValueError explicando a recusa."""
    value = str(_field(rec, mapping.get("value")) or "").strip()
    if not value:
        raise ValueError("valor vazio")
    declared = str(_field(rec, mapping.get("type")) or mapping.get("type_fixed") or "auto").strip().lower()
    want = IOC_TYPES.get(declared, "desconhecido")
    if want == "desconhecido":
        raise ValueError("tipo desconhecido")
    if want == "email" or (want is None and "@" in value and "://" not in value):
        if not EMAIL_RE.match(value):
            raise ValueError("e-mail inválido")
        ioc_type, norm = "email", value.lower()
    else:
        ioc = normalize(value)
        if ioc.type == "cve":
            raise ValueError("CVE não é IOC de observável")
        fam = {"ipv4": "ip", "ipv6": "ip", "md5": "hash", "sha1": "hash", "sha256": "hash"}
        if want and want != ioc.type and fam.get(ioc.type) != want:
            raise ValueError("tipo divergente do valor")
        ioc_type, norm = ioc.type, ioc.value
    if ioc_type not in stix.IOC_TO_SCO:
        raise ValueError("tipo sem observável")
    conf = _conf(_field(rec, mapping.get("confidence")), feed_conf) if mapping.get("confidence") else feed_conf
    return {"type": ioc_type, "value": norm, "confidence": conf,
            "first_seen": _safe_ts(_field(rec, mapping.get("first_seen"))) if mapping.get("first_seen") else None,
            "last_seen": _safe_ts(_field(rec, mapping.get("last_seen"))) if mapping.get("last_seen") else None,
            "description": _clean(_field(rec, mapping.get("description")), 200) if mapping.get("description") else ""}


def _safe_ts(v: Any) -> str | None:
    try:
        return stix.ts(v)
    except Exception:  # noqa: BLE001
        return None


def _iocs(s, feed, raw: bytes, rep, cnt, origin) -> None:
    mapping = feed.get("mapping") or {}
    for rec in _records(feed["kind"], raw, mapping)[:max_objects()]:
        cnt.fetched += 1
        try:
            m = map_record(rec, mapping, int(feed["confidence"]))
        except ValueError as exc:
            cnt.skip(str(exc)[:60])
            continue
        except Exception:  # noqa: BLE001 - data inválida etc.
            cnt.skip("registro inválido")
            continue
        oid, new = _ioc(s, m["type"], m["value"], m["confidence"], feed["tlp"], origin, rep, first_seen=m["first_seen"],
                        last_seen=m["last_seen"], evidence=m["description"] or f"linha do feed {feed['name']}")
        cnt.ok(oid, stix.IOC_TO_SCO[m["type"]], new)


def preview(kind: str, mapping: dict[str, Any], sample: str = "", url: str = "", feed_conf: int = 50, session=None) -> dict[str, Any]:
    """Pré-visualização do mapeamento (nada é gravado): colunas/campos encontrados e as 10 primeiras linhas mapeadas."""
    if kind not in ("csv", "json"):
        raise ValueError("Pré-visualização de mapeamento só para CSV e JSON.")
    if sample:
        raw = sample.encode("utf-8")[:egress.max_bytes()]
        origin = "amostra colada"
    elif url:
        raw = _fetch({"url": egress.validate_url(url), "auth_kind": "none"}, session)
        origin = "URL do feed"
    else:
        raise ValueError("Cole uma amostra ou informe a URL do feed.")
    mapping = {k: v for k, v in (mapping or {}).items() if v not in (None, "")}
    if not mapping.get("value"):
        mapping["value"] = ""
    recs = _records(kind, raw, mapping)
    cols: list[str] = []
    for r in recs[:20]:
        for k, v in r.items():
            if isinstance(v, dict):
                cols += [f"{k}.{k2}" for k2 in v if f"{k}.{k2}" not in cols]
            elif k not in cols and k is not None:
                cols.append(str(k))
    rows = []
    for r in recs[:10]:
        try:
            rows.append({"ok": True, **map_record(r, mapping, feed_conf)}) if mapping.get("value") else rows.append({"ok": False, "reason": "escolha a coluna do valor"})
        except Exception as exc:  # noqa: BLE001
            rows.append({"ok": False, "reason": str(exc)[:60], "raw": {k: str(v)[:60] for k, v in list(r.items())[:6]}})
    return {"origin": origin, "records": len(recs), "columns": cols[:60], "rows": rows,
            "mapped_ok": sum(1 for r in rows if r.get("ok"))}


def run_feed(fid: str, trigger: str = "manual", session=None) -> dict[str, Any]:
    feed = get_feed(fid)
    with _lock:
        if fid in _running:
            raise PermissionError("Este feed já está sendo importado.")
        _running.add(fid)
    run_id = str(uuid.uuid4())
    started = utcnow()
    cnt = _Counter()
    pages, cursor_after, err, rep = 0, feed.get("cursor"), None, None
    with _conn() as c:
        c.executescript(SCHEMA)
        c.execute("INSERT INTO feed_runs(id,feed_id,trigger,started_at,status,cursor_before) VALUES (?,?,?,?,?,?)",
                  (run_id, fid, trigger[:80], started, "em andamento", feed.get("cursor")))
    try:
        origin = _register_source(feed)
        if feed["kind"] == "taxii":
            taxii_objs, pages, cursor_after = _taxii_fetch(feed, session)
            raw = None
        else:
            raw, pages = _fetch(feed, session), 1
        with kb() as s:
            rep = s.report(("feed-run", fid, run_id), f"Importação do feed {feed['name']} — {started[:16].replace('T', ' ')} UTC", origin,
                           started, confidence=int(feed["confidence"]), tlp=feed["tlp"], origin=origin, labels=["threat-report"],
                           description=f"Proveniência: feed {KINDS[feed['kind']]} “{feed['name']}”, URL fixa {feed['url'][:200]}, TLP padrão "
                                       f"{feed['tlp']}, confiança {feed['confidence']} (teto). Execução {run_id} ({trigger[:60]}).")
            if feed["kind"] == "taxii":
                _import_stix(s, taxii_objs, feed, rep, cnt, origin)
            elif feed["kind"] == "rss":
                _rss(s, feed, raw, rep, cnt, origin)
            else:
                _iocs(s, feed, raw, rep, cnt, origin)
        status = "ok" if not cnt.skipped else "ok com itens ignorados"
    except (ValueError, PermissionError) as exc:
        err, status = egress.redact(exc), "erro"
    except Exception as exc:  # noqa: BLE001
        err, status = f"Falha inesperada ({type(exc).__name__}).", "erro"
        log.exception("feed %s", fid)
    finally:
        with _lock:
            _running.discard(fid)
    finished = utcnow()
    detail = {"skipped_by_reason": cnt.reasons, "types": cnt.types, "sample_ids": cnt.samples}
    with _conn() as c:
        c.execute("UPDATE feed_runs SET finished_at=?, status=?, fetched=?, created=?, updated=?, duplicates=?, skipped=?, pages=?, report_id=?, "
                  "cursor_after=?, detail_json=?, error=? WHERE id=?",
                  (finished, status, cnt.fetched, cnt.created, cnt.updated, cnt.duplicates, cnt.skipped, pages, rep if not err else None,
                   cursor_after, json.dumps(detail, ensure_ascii=False), err, run_id))
        c.execute("UPDATE feeds SET last_run_at=?, last_status=?, last_error=?, last_counts=?, cursor=? WHERE id=?",
                  (finished, status, err, json.dumps(cnt.summary()), cursor_after if not err else feed.get("cursor"), fid))
    if not err and (cnt.created or cnt.updated):
        try:
            from .knowledge import decay
            decay.refresh()
        except Exception:  # noqa: BLE001
            pass
    return get_run(run_id)


def get_run(run_id: str) -> dict[str, Any]:
    with _conn() as c:
        c.executescript(SCHEMA)
        r = c.execute("SELECT r.*, f.name AS feed_name, f.kind AS feed_kind FROM feed_runs r LEFT JOIN feeds f ON f.id=r.feed_id WHERE r.id=?",
                      (run_id,)).fetchone()
    if not r:
        raise LookupError("Execução não encontrada.")
    d = dict(r)
    d["detail"] = json.loads(d.pop("detail_json") or "{}")
    return d


def runs(fid: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
    with _conn() as c:
        c.executescript(SCHEMA)
        sql = "SELECT r.*, f.name AS feed_name FROM feed_runs r LEFT JOIN feeds f ON f.id=r.feed_id"
        args: list[Any] = []
        if fid:
            sql += " WHERE r.feed_id=?"
            args.append(fid)
        sql += " ORDER BY r.started_at DESC LIMIT ?"
        args.append(max(1, min(500, int(limit))))
        out = []
        for r in c.execute(sql, args):
            d = dict(r)
            d["detail"] = json.loads(d.pop("detail_json") or "{}")
            out.append(d)
        return out


# ============================================================================ agendamento
_sched: dict[str, Any] = {"thread": None, "stop": None, "last_tick": None}


def due_feeds(now: datetime | None = None) -> list[str]:
    now = now or datetime.now(timezone.utc)
    out = []
    for f in list_feeds():
        if not f["enabled"] or not f["interval_minutes"]:
            continue
        last = f.get("last_run_at")
        try:
            last_dt = datetime.fromisoformat(last) if last else None
        except ValueError:
            last_dt = None
        if not last_dt or last_dt + timedelta(minutes=f["interval_minutes"]) <= now:
            out.append(f["id"])
    return out


def tick() -> list[dict[str, Any]]:
    _sched["last_tick"] = utcnow()
    out = []
    for fid in due_feeds():
        try:
            out.append(run_feed(fid, trigger="agendado"))
        except Exception as exc:  # noqa: BLE001
            log.warning("feed agendado %s falhou: %s", fid, type(exc).__name__)
    return out


def start_scheduler() -> bool:
    if os.getenv("CTI_FEEDS_SCHEDULER", "true").lower() in ("0", "false", "no", "off"):
        return False
    if _sched["thread"] and _sched["thread"].is_alive():
        return True
    stop = threading.Event()

    def loop():
        while not stop.wait(60):
            try:
                tick()
            except Exception as exc:  # noqa: BLE001
                log.warning("agendador de feeds: %s", type(exc).__name__)
    t = threading.Thread(target=loop, name="cti-feeds", daemon=True)
    _sched.update(thread=t, stop=stop)
    t.start()
    return True


def scheduler_status() -> dict[str, Any]:
    t = _sched.get("thread")
    return {"running": bool(t and t.is_alive()), "last_tick": _sched.get("last_tick"),
            "enabled_by_env": os.getenv("CTI_FEEDS_SCHEDULER", "true").lower() not in ("0", "false", "no", "off"), "check_every_seconds": 60}


def status() -> dict[str, Any]:
    fs = list_feeds()
    errors = [f for f in fs if f.get("last_status") == "erro"]
    last = max((f["last_run_at"] for f in fs if f.get("last_run_at")), default=None)
    return {"feeds": len(fs), "enabled": sum(1 for f in fs if f["enabled"]), "by_kind": {k: sum(1 for f in fs if f["kind"] == k) for k in KINDS},
            "errors": len(errors), "last_error": errors[0]["last_error"] if errors else None, "last_sync": last,
            "scheduler": scheduler_status(), "slots": list(SLOTS), "kinds": KINDS, "tlps": list(TLPS)}
