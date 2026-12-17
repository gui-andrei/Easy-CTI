"""Cluster Elasticsearch/OpenSearch FALSO, em memória — SOMENTE PARA TESTES DE CONTRATO SIMULADOS.

Nenhum Elasticsearch real é contatado. Implementa o subconjunto da API REST usado pelo CTI (raiz, saúde, ILM/ISM,
modelos de índice, aliases de leitura/escrita, _bulk com versionamento externo e refresh, _search com bool/multi_match/
term/terms/ids/range/wildcard, ordenação + search_after, destaque simples, agregações terms/filter, _count, _refresh,
_delete_by_query (v2.4.2),
_cat/indices) e permite injetar falhas (401/403/429/5xx, cluster vermelho, erro TLS, recusa de documentos).
"""
from __future__ import annotations

import base64
import copy
import fnmatch
import json
import re
import unicodedata
from urllib.parse import unquote, urlsplit

import requests


class Resp:
    def __init__(self, status=200, body=None, headers=None):
        self.status_code = status
        self.content = b"" if body is None else json.dumps(body).encode()
        self.headers = headers or {"content-type": "application/json"}


def _fold(s) -> str:
    s = unicodedata.normalize("NFKD", str(s)).encode("ascii", "ignore").decode().lower()
    return s


def _tokens(s) -> list[str]:
    return re.findall(r"[a-z0-9_]+", _fold(s))


def _get(doc, path):
    cur = doc
    for p in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(p)
        else:
            return None
    return cur


def _vals(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


class FakeCluster:
    """Estado do cluster. ``FakeES`` (sessão HTTP) usa uma instância compartilhada."""

    def __init__(self, flavor="elasticsearch", version="8.15.3", require_auth=False, api_key=None, basic=None):
        self.flavor = flavor
        self.version = version if flavor == "elasticsearch" else "2.17.1"
        self.health = "green"
        self.require_auth = require_auth
        self.api_key = api_key
        self.basic = basic
        self.forbid: set[str] = set()      # prefixos de caminho que respondem 403
        self.fail_queue: list[tuple[int, dict]] = []  # próximas respostas forçadas (status, corpo)
        self.tls_error = False
        self.down = False
        self.reject_ids: set[str] = set()  # documentos recusados com 400 (mapper_parsing_exception)
        self.throttle_ids: set[str] = set()  # documentos recusados com 429 no item do bulk
        self.policies: dict[str, dict] = {}
        self.templates: dict[str, dict] = {}
        self.indices: dict[str, dict] = {}   # nome → {"docs": {id: (version, src)}, "pending": {...}, "mappings": {}, "settings": {}}
        self.aliases: dict[str, dict[str, dict]] = {}  # alias → {índice: {is_write_index}}
        self.requests: list[dict] = []

    # ------------------------------------------------------------------ utilitários
    def resolve(self, name: str, write=False) -> list[str]:
        out = []
        for part in name.split(","):
            if part in self.indices:
                out.append(part)
            elif part in self.aliases:
                members = self.aliases[part]
                if write:
                    w = [i for i, m in members.items() if m.get("is_write_index")] or (list(members) if len(members) == 1 else [])
                    out += w
                else:
                    out += list(members)
            elif "*" in part:
                out += [i for i in self.indices if fnmatch.fnmatch(i, part)]
        return list(dict.fromkeys(out))

    def _create_index(self, name: str, body: dict | None = None):
        if name in self.indices:
            return Resp(400, {"error": {"type": "resource_already_exists_exception", "reason": f"index [{name}] already exists"}, "status": 400})
        idx = {"docs": {}, "pending": {}, "mappings": {}, "settings": {}}
        for tname, t in sorted(self.templates.items(), key=lambda kv: kv[1].get("priority", 0)):
            if any(fnmatch.fnmatch(name, p) for p in t.get("index_patterns", [])):
                tpl = t.get("template") or {}
                idx["mappings"] = copy.deepcopy(tpl.get("mappings") or {})
                idx["settings"] = copy.deepcopy(tpl.get("settings") or {})
                for a in (tpl.get("aliases") or {}):
                    self.aliases.setdefault(a, {})[name] = {}
        self.indices[name] = idx
        for a, opts in ((body or {}).get("aliases") or {}).items():
            self.aliases.setdefault(a, {})[name] = dict(opts or {})
        return Resp(200, {"acknowledged": True, "index": name})

    # ------------------------------------------------------------------ documentos
    def _write(self, op, meta, src):
        idx_name = meta.get("_index")
        did = meta.get("_id")
        targets = self.resolve(idx_name, write=True) if idx_name else []
        if not targets:
            if op == "delete":
                return {"status": 404, "result": "not_found"}
            if idx_name in self.aliases:
                return {"status": 400, "error": {"type": "illegal_argument_exception", "reason": "no write index is defined for alias"}}
            # criação automática (o CTI nunca deve depender disto)
            self._create_index(idx_name)
            targets = [idx_name]
        idx = self.indices[targets[0]]
        if did in self.reject_ids:
            return {"status": 400, "error": {"type": "mapper_parsing_exception", "reason": "failed to parse field [simulado]"}}
        if did in self.throttle_ids:
            return {"status": 429, "error": {"type": "es_rejected_execution_exception", "reason": "rejected execution (simulado)"}}
        cur = idx["docs"].get(did) or idx["pending"].get(did)
        version = meta.get("version")
        vt = meta.get("version_type")
        if op == "create":
            if cur is not None:
                return {"status": 409, "error": {"type": "version_conflict_engine_exception", "reason": "document already exists"}}
            idx["pending"][did] = (1, src)
            return {"status": 201, "result": "created", "_index": targets[0], "_id": did}
        if vt in ("external", "external_gte") and cur is not None:
            if (vt == "external_gte" and version < cur[0]) or (vt == "external" and version <= cur[0]):
                return {"status": 409, "error": {"type": "version_conflict_engine_exception",
                                                 "reason": f"current version [{cur[0]}] is higher than provided [{version}]"}}
        if op == "delete":
            if cur is None:
                return {"status": 404, "result": "not_found"}
            idx["docs"].pop(did, None)
            idx["pending"].pop(did, None)
            return {"status": 200, "result": "deleted"}
        newv = version if vt else ((cur[0] + 1) if cur else 1)
        idx["pending"][did] = (newv, src)
        return {"status": 200 if cur else 201, "result": "updated" if cur else "created", "_index": targets[0], "_id": did}

    def refresh(self, names=None):
        for n in (self.resolve(names) if names else list(self.indices)):
            idx = self.indices[n]
            idx["docs"].update(idx["pending"])
            idx["pending"].clear()

    def all_docs(self, name: str, include_pending=False):
        for n in self.resolve(name):
            idx = self.indices[n]
            docs = dict(idx["docs"])
            if include_pending:
                docs.update(idx["pending"])
            for did, (v, src) in docs.items():
                yield n, did, v, src

    def count_table(self, table: str) -> int:
        return sum(1 for n in self.indices for _, _, _, s in self.all_docs(n, include_pending=True) if s.get("table") == table)

    # ------------------------------------------------------------------ consulta
    def _match(self, q, src, did) -> float:
        if not q or "match_all" in q:
            return 1.0
        if "bool" in q:
            b = q["bool"]
            for f in _vals(b.get("filter")) + _vals(b.get("must")):
                if not self._match(f, src, did):
                    return 0.0
            for f in _vals(b.get("must_not")):
                if self._match(f, src, did):
                    return 0.0
            should = _vals(b.get("should"))
            score = sum(self._match(f, src, did) for f in should)
            msm = b.get("minimum_should_match", 0 if (b.get("filter") or b.get("must")) else (1 if should else 0))
            if should and msm and sum(1 for f in should if self._match(f, src, did)) < msm:
                return 0.0
            return score + 1.0
        if "ids" in q:
            return 1.0 if did in q["ids"]["values"] else 0.0
        if "term" in q:
            (field, val), = q["term"].items()
            val = val.get("value") if isinstance(val, dict) else val
            return 1.0 if any(v == val or str(v) == str(val) for v in _vals(_get(src, field))) else 0.0
        if "terms" in q:
            (field, vals), = q["terms"].items()
            return 1.0 if any(v in vals for v in _vals(_get(src, field))) else 0.0
        if "wildcard" in q:
            (field, val), = q["wildcard"].items()
            val = val.get("value") if isinstance(val, dict) else val
            return 1.0 if any(fnmatch.fnmatch(str(v).lower(), str(val).lower()) for v in _vals(_get(src, field))) else 0.0
        if "range" in q:
            (field, cond), = q["range"].items()
            vals = _vals(_get(src, field))
            if not vals:
                return 0.0
            v = str(vals[0])
            for op, lim in cond.items():
                lim = str(lim)
                if lim.startswith("now-") and lim.endswith("d"):
                    from datetime import datetime, timedelta, timezone
                    lim = (datetime.now(timezone.utc) - timedelta(days=int(lim[4:-1]))).isoformat()
                if (op == "gte" and not v >= lim) or (op == "lte" and not v <= lim) or (op == "gt" and not v > lim) or (op == "lt" and not v < lim):
                    return 0.0
            return 1.0
        if "multi_match" in q:
            mm = q["multi_match"]
            qt = _tokens(mm["query"])
            best = 0.0
            for f in mm.get("fields", []):
                name, _, boost = f.partition("^")
                values = _vals(_get(src, name))
                toks = set()
                for v in values:
                    toks.update(_tokens(v))
                exact = any(_fold(v) == _fold(mm["query"]) for v in values)
                hit = all(t in toks for t in qt) if mm.get("operator") == "and" else any(t in toks for t in qt)
                if hit or exact:
                    best = max(best, (float(boost) if boost else 1.0) * (1 + len(qt)))
            return best
        if "match" in q:
            (field, val), = q["match"].items()
            val = val.get("query") if isinstance(val, dict) else val
            toks = set(t for v in _vals(_get(src, field)) for t in _tokens(v))
            return 1.0 if any(t in toks for t in _tokens(val)) else 0.0
        raise ValueError(f"consulta não suportada pelo cluster falso: {list(q)}")

    def _agg(self, spec, docs):
        out = {}
        for name, a in (spec or {}).items():
            if "terms" in a:
                field = a["terms"]["field"]
                counts = {}
                for _, _, src in docs:
                    for v in _vals(_get(src, field)):
                        counts[v] = counts.get(v, 0) + 1
                bs = sorted(counts.items(), key=lambda kv: (-kv[1], str(kv[0])))[: a["terms"].get("size", 10)]
                out[name] = {"buckets": [{"key": k, "doc_count": c} for k, c in bs]}
            elif "filter" in a:
                sub = [d for d in docs if self._match(a["filter"], d[2], d[1])]
                out[name] = {"doc_count": len(sub), **self._agg(a.get("aggs"), sub)}
        return out

    def search(self, names, body, count_only=False):
        body = body or {}
        q = body.get("query")
        docs = []
        for n in self.resolve(names):
            for did, (v, src) in self.indices[n]["docs"].items():
                sc = self._match(q, src, did)
                if sc:
                    docs.append((n, did, src, sc))
        if count_only:
            return {"count": len(docs)}
        sort = body.get("sort") or [{"_score": "desc"}]

        def key_of(d):
            out = []
            for s in sort:
                (field, opt), = (s.items() if isinstance(s, dict) else [(s, "asc")])
                order = opt if isinstance(opt, str) else opt.get("order", "asc")
                val = d[3] if field == "_score" else _get(d[2], field)
                val = _vals(val)[0] if _vals(val) else ""
                out.append((order, val))
            return out

        def norm(order, val):
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                return (0, -val if order == "desc" else val)
            s = str(val)
            return (1, tuple(-ord(ch) for ch in s) + (1,) if order == "desc" else tuple(ord(ch) for ch in s))

        def cmp_key(d):
            return [norm(o, v) for o, v in key_of(d)]
        docs.sort(key=cmp_key)
        after = body.get("search_after")
        if after:
            orders = []
            for s in sort:
                if isinstance(s, str):
                    orders.append("asc")
                else:
                    (_, opt), = s.items()
                    orders.append(opt if isinstance(opt, str) else opt.get("order", "asc"))
            ref = [norm(o, v) for o, v in zip(orders, after)]
            docs = [d for d in docs if cmp_key(d) > ref]
        size = body.get("size", 10)
        page = docs[:size]
        src_filter = body.get("_source", True)
        hits = []
        for n, did, src, sc in page:
            s = src
            if src_filter is False:
                s = None
            elif isinstance(src_filter, list):
                s = {k: v for k, v in src.items() if k in src_filter}
            elif isinstance(src_filter, dict) and src_filter.get("excludes"):
                s = {k: v for k, v in src.items() if k not in src_filter["excludes"]}
            h = {"_index": n, "_id": did, "_score": sc, "sort": [v for _, v in key_of((n, did, src, sc))]}
            if s is not None:
                h["_source"] = s
            if body.get("highlight") and q:
                qt = []
                for part in json.dumps(q).split('"query": ')[1:]:
                    qt += _tokens(part.split('"')[1]) if part.startswith('"') else []
                hl = {}
                for f in body["highlight"].get("fields", {}):
                    text = " ".join(str(x) for x in _vals(_get(src, f)))
                    if text and any(t in _tokens(text) for t in qt):
                        pre, post = body["highlight"].get("pre_tags", ["<em>"])[0], body["highlight"].get("post_tags", ["</em>"])[0]
                        frag = text[:160]
                        for t in set(qt):
                            frag = re.sub(rf"(?i)\b({re.escape(t)})\b", lambda m: pre + m.group(1) + post, frag)
                        hl[f] = [frag]
                if hl:
                    h["highlight"] = hl
            hits.append(h)
        res = {"took": 1, "timed_out": False, "hits": {"total": {"value": len(docs), "relation": "eq"}, "max_score": None, "hits": hits}}
        if body.get("aggs"):
            res["aggregations"] = self._agg(body["aggs"], [(n, did, src) for n, did, src, _ in docs])
        return res


class FakeES:
    """Sessão HTTP falsa (substitui ``requests.Session`` em ``cti.storage.es_client.TRANSPORT``)."""

    cluster: FakeCluster = FakeCluster()

    def __init__(self):
        self.c = FakeES.cluster

    def close(self):
        pass

    def _auth_ok(self, headers) -> bool:
        if not self.c.require_auth:
            return True
        h = (headers or {}).get("Authorization", "")
        if self.c.api_key and h == "ApiKey " + self.c.api_key:
            return True
        if self.c.basic and h == "Basic " + base64.b64encode(self.c.basic.encode()).decode():
            return True
        return False

    def request(self, method, url, params=None, data=None, headers=None, timeout=None, verify=True, allow_redirects=False):
        c = self.c
        path = unquote(urlsplit(url).path)
        body = None
        nd = None
        if data:
            text = data.decode("utf-8") if isinstance(data, bytes) else data
            if (headers or {}).get("Content-Type") == "application/x-ndjson":
                nd = [json.loads(line) for line in text.splitlines() if line.strip()]
            else:
                body = json.loads(text)
        c.requests.append({"method": method, "path": path, "params": dict(params or {}), "body": body, "ndjson": nd,
                           "verify": verify, "auth": (headers or {}).get("Authorization", "")})
        if c.down:
            raise requests.ConnectionError("conexão recusada (simulado)")
        if c.tls_error:
            raise requests.exceptions.SSLError("certificate verify failed (simulado)")
        if not self._auth_ok(headers):
            return Resp(401, {"error": {"type": "security_exception", "reason": "missing authentication credentials"}, "status": 401})
        if any(path.startswith(p) for p in c.forbid):
            return Resp(403, {"error": {"type": "security_exception", "reason": "action is unauthorized for user [cti]"}, "status": 403})
        if c.fail_queue:
            st, b = c.fail_queue.pop(0)
            return Resp(st, b, {"Retry-After": "0"})
        p = [x for x in path.split("/") if x]
        params = params or {}
        try:
            return self._route(method, p, params, body, nd)
        except ValueError as exc:
            return Resp(400, {"error": {"type": "parsing_exception", "reason": str(exc)}, "status": 400})

    def _route(self, method, p, params, body, nd):
        c = self.c
        if not p:
            return Resp(200, {"name": "no-simulado", "cluster_name": "cti-lab-simulado",
                              "version": {"number": c.version, "distribution": c.flavor} if c.flavor == "opensearch"
                              else {"number": c.version, "build_flavor": "default"}, "tagline": "SIMULADO"})
        if p == ["_cluster", "health"]:
            return Resp(200, {"cluster_name": "cti-lab-simulado", "status": c.health, "number_of_nodes": 1, "active_shards": len(c.indices),
                              "unassigned_shards": 0 if c.health == "green" else len(c.indices)})
        if p[0] == "_ilm" and p[1] == "policy":
            c.policies[p[2]] = body
            return Resp(200, {"acknowledged": True})
        if p[:2] == ["_plugins", "_ism"]:
            name = p[3]
            if method == "GET":
                if name not in c.policies:
                    return Resp(404, {"error": {"type": "status_exception", "reason": "Policy not found"}, "status": 404})
                return Resp(200, {"_id": name, "_seq_no": 1, "_primary_term": 1, "policy": c.policies[name]["policy"]})
            if name in c.policies and "if_seq_no" not in params:
                return Resp(409, {"error": {"type": "version_conflict_engine_exception", "reason": "policy exists"}, "status": 409})
            c.policies[name] = body
            return Resp(200, {"_id": name, "_seq_no": 1, "_primary_term": 1})
        if p[0] == "_index_template":
            c.templates[p[1]] = body
            return Resp(200, {"acknowledged": True})
        if p[0] == "_alias":
            name = p[1]
            if "*" in name:
                out = {}
                for a, members in c.aliases.items():
                    if fnmatch.fnmatch(a, name):
                        for i in members:
                            out.setdefault(i, {"aliases": {}})["aliases"][a] = {}
                return Resp(200, out)
            if name not in c.aliases:
                return Resp(404, {"error": f"alias [{name}] missing", "status": 404})
            return Resp(200, {i: {"aliases": {name: m}} for i, m in c.aliases[name].items()})
        if p == ["_aliases"]:
            for act in body["actions"]:
                (kind, a), = act.items()
                if kind == "add":
                    c.aliases.setdefault(a["alias"], {})[a["index"]] = {"is_write_index": a.get("is_write_index", False)} if a.get("is_write_index") else {}
                elif kind == "remove":
                    c.aliases.get(a["alias"], {}).pop(a["index"], None)
            return Resp(200, {"acknowledged": True})
        if p == ["_bulk"]:
            items = []
            i = 0
            while i < len(nd):
                (op, meta), = nd[i].items()
                src = None
                if op in ("index", "create"):
                    src = nd[i + 1]
                    i += 2
                else:
                    i += 1
                r = c._write(op, meta, src)
                items.append({op: {"_index": meta.get("_index"), "_id": meta.get("_id"), **r}})
            if params.get("refresh") in ("wait_for", "true", ""):
                c.refresh()
            return Resp(200, {"took": 1, "errors": any(next(iter(x.values())).get("error") for x in items), "items": items})
        if p[0] == "_cat" and p[1] == "indices":
            pat = p[2] if len(p) > 2 else "*"
            rows = []
            for n, idx in sorted(c.indices.items()):
                if fnmatch.fnmatch(n, pat):
                    rows.append({"index": n, "health": c.health, "status": "open", "docs.count": str(len(idx["docs"]) + len(idx["pending"])),
                                 "store.size": f"{(len(idx['docs']) + 1) * 2}kb"})
            return Resp(200, rows)
        target = p[0]
        if len(p) == 1 and method == "PUT":
            return c._create_index(target, body)
        if len(p) >= 2 and p[1] == "_mapping" and method == "PUT":
            for n in c.resolve(target, write=True) or c.resolve(target):
                c.indices[n]["mappings"].setdefault("properties", {}).update(body.get("properties") or {})
            return Resp(200, {"acknowledged": True})
        if len(p) >= 2 and p[1] == "_refresh":
            c.refresh(target)
            return Resp(200, {"_shards": {"total": 1, "successful": 1, "failed": 0}})
        if len(p) >= 2 and p[1] == "_delete_by_query" and method == "POST":  # v2.4.2: limpeza de pesquisas
            names = c.resolve(target)
            if not names and params.get("ignore_unavailable") != "true":
                return Resp(404, {"error": {"type": "index_not_found_exception", "reason": f"no such index [{target}]"}, "status": 404})
            q = (body or {}).get("query")
            deleted = 0
            for n in names:
                idx = c.indices[n]
                for did, (v, src) in list(idx["docs"].items()):  # só documentos visíveis (já com refresh), como no cluster real
                    if c._match(q, src, did):
                        idx["docs"].pop(did, None)
                        deleted += 1
            if params.get("refresh") in ("true", ""):
                c.refresh(target)
            return Resp(200, {"took": 1, "timed_out": False, "total": deleted, "deleted": deleted, "version_conflicts": 0, "failures": []})
        if len(p) >= 2 and p[1] in ("_search", "_count"):
            if not c.resolve(target) and params.get("ignore_unavailable") != "true":
                return Resp(404, {"error": {"type": "index_not_found_exception", "reason": f"no such index [{target}]"}, "status": 404})
            return Resp(200, c.search(target, body, count_only=p[1] == "_count"))
        return Resp(400, {"error": {"type": "simulado", "reason": f"rota não implementada no cluster falso: {method} /{'/'.join(p)}"}})


def install(monkeypatch=None, **kw) -> FakeCluster:
    """Troca o transporte HTTP do CTI pelo cluster falso (novo estado). Retorna o cluster para inspeção."""
    from cti.storage import es_client
    FakeES.cluster = FakeCluster(**kw)
    if monkeypatch is not None:
        monkeypatch.setattr(es_client, "TRANSPORT", FakeES)
    else:
        es_client.TRANSPORT = FakeES
    return FakeES.cluster
