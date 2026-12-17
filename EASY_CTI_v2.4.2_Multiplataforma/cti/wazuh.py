"""Wazuh (v2.4.0, etapa 3) — ver docs/WAZUH.md. **Contrato SIMULADO nos testes; validar com a versão instalada.**

* **API do servidor (manager)**, porta 55000: JWT por ``POST /security/user/authenticate`` (usuário:senha no cofre,
  ``WAZUH_API_CREDENTIALS``) → listas CDB por tipo de IOC (``cti_ip``, ``cti_domain``, ``cti_url``, ``cti_hash``,
  ``cti_email``) com ``PUT /lists/files/{arquivo}?overwrite=true``. O envio só acontece pela fila de aprovação.
  Listas CDB novas/alteradas exigem **reinício do manager** para valer: o CTI **nunca reinicia sozinho** — mostra o
  comando e oferece o botão “Reiniciar o manager” (``PUT /manager/restart``) apenas para o administrador, com
  confirmação digitada e auditoria.
* **Indexador** (OpenSearch REST, porta 9200), cliente **separado e somente leitura** (``WAZUH_INDEXER_CREDENTIALS``,
  usuário com permissão só de leitura em ``wazuh-alerts-*``) — nada a ver com o Elasticsearch/OpenSearch do próprio CTI.
  Consultas sempre limitadas no tempo (1–168 h) e ao padrão de índice ``wazuh-alerts-*`` → avistamentos.
* Hosts internos só com ``CTI_EGRESS_INTERNAL_ALLOWLIST``; TLS verificado (CA própria em ``CTI_WAZUH_CA_BUNDLE``).
"""
from __future__ import annotations

import os
import re
import threading
import time
from typing import Any

from . import egress, intstate

PREFIX = "wazuh"
API_SECRET = "WAZUH_API_CREDENTIALS"
IDX_SECRET = "WAZUH_INDEXER_CREDENTIALS"
DEFAULTS = {"api_url": "", "indexer_url": "", "index_pattern": "wazuh-alerts-*", "alerts_hours": 24, "list_prefix": "cti"}
LIST_TYPES = {"ip": "ip", "domain": "domain", "url": "url", "hash": "hash", "email": "email"}
FIELDS = {"ip": ["data.srcip", "data.dstip", "data.src_ip", "data.dest_ip", "data.win.eventdata.sourceIp", "data.win.eventdata.destinationIp"],
          "domain": ["data.hostname", "data.dns.question.name", "data.win.eventdata.queryName", "data.domain"],
          "url": ["data.url", "data.http.url"],
          "hash": ["syscheck.md5_after", "syscheck.sha1_after", "syscheck.sha256_after", "data.virustotal.source.md5",
                   "data.virustotal.source.sha1", "data.win.eventdata.hashes"],
          "email": ["data.srcuser", "data.dstuser", "data.email.from", "data.email.to"]}
PATHS = {"auth": "/security/user/authenticate", "lists": "/lists", "list_file": "/lists/files/{filename}", "restart": "/manager/restart",
         "info": "/manager/info", "search": "/{pattern}/_search"}
INDEX_RE = re.compile(r"^wazuh-alerts-[A-Za-z0-9*._-]{0,60}$")
_tok_lock = threading.Lock()
_tokens: dict[str, tuple[str, float]] = {}


class WazuhError(RuntimeError):
    pass


def settings() -> dict[str, Any]:
    return intstate.get(PREFIX, DEFAULTS)


def save_settings(values: dict[str, Any]) -> dict[str, Any]:
    keep: dict[str, Any] = {}
    for k in ("api_url", "indexer_url"):
        if k in values:
            v = str(values[k] or "").strip().rstrip("/")
            if v:
                egress.validate_url(v)
            keep[k] = v
    if "index_pattern" in values:
        if not INDEX_RE.match(str(values["index_pattern"])):
            raise ValueError("Padrão de índice deve começar com wazuh-alerts- (ex.: wazuh-alerts-*).")
        keep["index_pattern"] = values["index_pattern"]
    if "alerts_hours" in values:
        if not 1 <= int(values["alerts_hours"]) <= 168:
            raise ValueError("Janela de alertas entre 1 e 168 horas.")
        keep["alerts_hours"] = int(values["alerts_hours"])
    if "list_prefix" in values:
        if not re.fullmatch(r"[a-z][a-z0-9_]{1,20}", str(values["list_prefix"])):
            raise ValueError("Prefixo das listas: letras minúsculas, números e _ (2–21).")
        keep["list_prefix"] = values["list_prefix"]
    intstate.put(PREFIX, keep)
    return settings()


def _verify() -> Any:
    ca = os.getenv("CTI_WAZUH_CA_BUNDLE", "").strip()
    if ca:
        return ca
    return os.getenv("CTI_WAZUH_VERIFY_TLS", "true").lower() not in ("0", "false", "no", "off")


def _creds(name: str) -> tuple[str, str]:
    from .vault import get_runtime_secret, is_unlocked
    if not is_unlocked():
        raise WazuhError("Cofre bloqueado: abra o cofre para usar as credenciais do Wazuh.")
    user, _, pw = get_runtime_secret(name).partition(":")
    if not user or not pw:
        raise WazuhError(f"Credencial ausente no cofre ({name} = usuário:senha).")
    return user, pw


def list_name(cti_type: str) -> str:
    return f"{settings()['list_prefix']}_{LIST_TYPES[cti_type]}"


def cdb_key(value: str) -> str:
    """Chave CDB: valores com ':' (URLs, IPv6) vão entre aspas, como pede o formato de listas do Wazuh."""
    v = str(value).replace('"', "").replace("\n", "").strip()
    return f'"{v}"' if ":" in v else v


def cdb_content(entries: list[dict[str, Any]]) -> str:
    lines = sorted({f"{cdb_key(e['value'])}:{e.get('label') or 'cti'}" for e in entries})
    return "\n".join(lines) + ("\n" if lines else "")


class WazuhAPI:
    def __init__(self, url: str | None = None, user: str | None = None, password: str | None = None, session=None):
        self.url = (url or settings()["api_url"]).rstrip("/")
        if not self.url:
            raise WazuhError("Informe a URL da API do Wazuh (ex.: https://wazuh-manager.exemplo.internal:55000).")
        egress.validate_url(self.url)
        if user is None:
            user, password = _creds(API_SECRET)
        self.user, self._pw, self.session = user, password or "", session
        self.calls: list[str] = []

    def _secrets(self):
        return (self._pw, _tokens.get(self.url, ("", 0))[0])

    def token(self, force: bool = False) -> str:
        with _tok_lock:
            cur = _tokens.get(self.url)
            if cur and not force and cur[1] - 30 > time.time():
                return cur[0]
        try:
            r = egress.request("POST", self.url + PATHS["auth"], session=self.session, auth=(self.user, self._pw), verify=_verify(),
                               headers={"Accept": "application/json"}, secrets=(self._pw,))
        except egress.EgressError as exc:
            raise WazuhError(f"Wazuh API: {exc}") from None
        self.calls.append("POST " + PATHS["auth"])
        if r.status_code in (401, 403):
            raise WazuhError("Wazuh API recusou usuário/senha (HTTP %d)." % r.status_code)
        if r.status_code >= 400:
            raise WazuhError(f"Wazuh API respondeu HTTP {r.status_code} na autenticação.")
        try:
            tok = r.json()["data"]["token"]
        except (ValueError, KeyError, TypeError):
            raise WazuhError("Resposta de autenticação do Wazuh inesperada.") from None
        with _tok_lock:
            _tokens[self.url] = (tok, time.time() + 900)
        return tok

    def call(self, method: str, path: str, params: Any = None, data: Any = None, json_body: Any = None,
             content_type: str | None = None) -> dict[str, Any]:
        refreshed = False
        while True:
            h = {"Authorization": f"Bearer {self.token()}", "Accept": "application/json"}
            if content_type:
                h["Content-Type"] = content_type
            try:
                r = egress.request(method, self.url + path, session=self.session, params=params, data=data, json_body=json_body,
                                   headers=h, verify=_verify(), secrets=self._secrets())
            except egress.EgressError as exc:
                raise WazuhError(f"Wazuh API: {exc}") from None
            self.calls.append(f"{method} {path}")
            if r.status_code == 401 and not refreshed:
                refreshed = True
                self.token(force=True)
                continue
            if r.status_code == 429:
                raise WazuhError("Limite de requisições da API do Wazuh atingido (HTTP 429).")
            try:
                body = r.json() if r.content else {}
            except ValueError:
                body = {}
            if r.status_code >= 400 or (isinstance(body, dict) and body.get("error") not in (None, 0)):
                detail = body.get("detail") or body.get("title") or body.get("message") or ""
                raise WazuhError(egress.redact(f"Wazuh API respondeu HTTP {r.status_code}{': ' + str(detail)[:160] if detail else ''}", *self._secrets()))
            return body

    def test(self) -> dict[str, Any]:
        info = self.call("GET", PATHS["info"])
        items = ((info.get("data") or {}).get("affected_items") or [{}])
        return {"ok": True, "version": (items[0] or {}).get("version"), "calls": self.calls}

    def put_list(self, filename: str, content: str) -> dict[str, Any]:
        return self.call("PUT", PATHS["list_file"].format(filename=filename), params={"overwrite": "true"}, data=content.encode("utf-8"),
                         content_type="application/octet-stream")

    def restart(self) -> dict[str, Any]:
        return self.call("PUT", PATHS["restart"])


class WazuhIndexer:
    """Cliente SOMENTE LEITURA do indexador do Wazuh (só ``_search`` em ``wazuh-alerts-*``)."""

    def __init__(self, url: str | None = None, user: str | None = None, password: str | None = None, pattern: str | None = None, session=None):
        st = settings()
        self.url = (url or st["indexer_url"]).rstrip("/")
        if not self.url:
            raise WazuhError("Informe a URL do indexador do Wazuh (ex.: https://wazuh-indexer.exemplo.internal:9200).")
        egress.validate_url(self.url)
        self.pattern = pattern or st["index_pattern"]
        if not INDEX_RE.match(self.pattern):
            raise WazuhError("Padrão de índice inválido (somente wazuh-alerts-*).")
        if user is None:
            user, password = _creds(IDX_SECRET)
        self.user, self._pw, self.session = user, password or "", session
        self.calls: list[str] = []

    def search(self, body: dict[str, Any]) -> dict[str, Any]:
        path = PATHS["search"].format(pattern=self.pattern)
        try:
            r = egress.request("POST", self.url + path, session=self.session, json_body=body, auth=(self.user, self._pw), verify=_verify(),
                               headers={"Accept": "application/json"}, secrets=(self._pw,))
        except egress.EgressError as exc:
            raise WazuhError(f"Indexador do Wazuh: {exc}") from None
        self.calls.append("POST " + path)
        if r.status_code in (401, 403):
            raise WazuhError(f"Indexador do Wazuh recusou o acesso (HTTP {r.status_code}). Use um usuário com leitura em wazuh-alerts-*.")
        if r.status_code >= 400:
            raise WazuhError(f"Indexador do Wazuh respondeu HTTP {r.status_code}.")
        try:
            return r.json()
        except ValueError:
            raise WazuhError("Resposta do indexador inválida.") from None

    def test(self) -> dict[str, Any]:
        data = self.search({"size": 0, "query": {"range": {"timestamp": {"gte": "now-1h"}}}, "track_total_hits": True})
        total = ((data.get("hits") or {}).get("total") or {})
        return {"ok": True, "alerts_last_hour": total.get("value") if isinstance(total, dict) else total, "calls": self.calls}


def query_for(values: dict[str, list[str]], hours: int, size: int = 500) -> dict[str, Any]:
    should = []
    for t, vals in values.items():
        if not vals:
            continue
        for f in FIELDS[t]:
            should.append({"terms": {f: vals[:1000]}})
    return {"size": max(1, min(1000, size)), "sort": [{"timestamp": {"order": "desc"}}],
            "_source": ["timestamp", "agent.name", "agent.id", "rule.id", "rule.description", "rule.level"] + sorted({f for t in values for f in FIELDS[t]}),
            "query": {"bool": {"filter": [{"range": {"timestamp": {"gte": f"now-{int(hours)}h"}}}],
                               "should": should, "minimum_should_match": 1}}}


def _get(src: dict[str, Any], dotted: str) -> Any:
    cur: Any = src
    for p in dotted.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(p)
    return cur


def import_alerts(hours: int | None = None, size: int = 500, session=None) -> dict[str, Any]:
    from . import sightings
    from .knowledge import decay
    hours = int(hours or settings()["alerts_hours"])
    if not 1 <= hours <= 168:
        raise ValueError("Janela de alertas entre 1 e 168 horas.")
    active = decay.listing("ativo", limit=5000, recalc=True)["items"]
    values: dict[str, list[str]] = {t: [] for t in FIELDS}
    for i in active:
        if i["type"] in values:
            values[i["type"]].append(i["value"])
    if not any(values.values()):
        return {"window_hours": hours, "alerts": 0, "sightings": 0, "unknown": 0, "note": "Nenhum IOC ativo para procurar."}
    idx = WazuhIndexer(session=session)
    data = idx.search(query_for(values, hours, size))
    hits = (data.get("hits") or {}).get("hits") or []
    lookup = {(t, v.lower()): t for t, vs in values.items() for v in vs}
    groups: dict[tuple[str, str, str], dict[str, Any]] = {}
    for h in hits:
        src = h.get("_source") or {}
        host = _get(src, "agent.name") or ""
        when = src.get("timestamp")
        for t, fields in FIELDS.items():
            for f in fields:
                v = _get(src, f)
                for cand in (v if isinstance(v, list) else [v]):
                    if not isinstance(cand, str):
                        continue
                    found = [c for c in ([cand] + re.findall(r"[A-Fa-f0-9]{32,64}", cand) if t == "hash" else [cand])
                             if (t, c.lower()) in lookup]
                    for c in found:
                        cti_type = {"ip": "ipv6" if ":" in c else "ipv4", "hash": {32: "md5", 40: "sha1", 64: "sha256"}.get(len(c), "sha256")}.get(t, t)
                        key = (cti_type, c.lower(), str(host))
                        g = groups.setdefault(key, {"type": cti_type, "value": c.lower(), "host": host, "count": 0, "first_seen": when,
                                                    "last_seen": when, "alert_ids": [], "evidence": ""})
                        g["count"] += 1
                        g["alert_ids"].append(h.get("_id"))
                        if when:
                            g["first_seen"], g["last_seen"] = min(g["first_seen"] or when, when), max(g["last_seen"] or when, when)
                        rule = src.get("rule") or {}
                        g["evidence"] = f"Wazuh regra {rule.get('id', '?')} (nível {rule.get('level', '?')}): {str(rule.get('description') or '')[:160]} · campo {f}"
    out = sightings.record("wazuh", list(groups.values()), window=f"últimas {hours} h em {idx.pattern}")
    res = {"window_hours": hours, "index_pattern": idx.pattern, "alerts": len(hits), "iocs_in_alerts": len(groups), **out, "calls": idx.calls}
    intstate.mark(PREFIX, "alerts", True, {k: res[k] for k in ("alerts", "sightings", "unknown")})
    return res


def build_requests(items: list[dict[str, Any]], current: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """Requisições exatas (PUT do arquivo inteiro de cada lista afetada) — prévia dry-run sem credenciais."""
    st = settings()
    out = []
    for cti_type in sorted({i["ioc_type"] for i in items}):
        entries = current.get(cti_type, [])
        name = list_name(cti_type)
        out.append({"method": "PUT", "url": (st["api_url"] or "https://<api-do-wazuh>:55000") + PATHS["list_file"].format(filename=name),
                    "params": {"overwrite": "true"}, "content_type": "application/octet-stream", "list": name, "entries": len(entries),
                    "body": cdb_content(entries)})
    return out


def push(items: list[dict[str, Any]], current: dict[str, list[dict[str, Any]]], session=None) -> dict[int, dict[str, Any]]:
    api = WazuhAPI(session=session)
    res: dict[int, dict[str, Any]] = {}
    for cti_type in sorted({i["ioc_type"] for i in items}):
        name = list_name(cti_type)
        try:
            api.put_list(name, cdb_content(current.get(cti_type, [])))
            for i in items:
                if i["ioc_type"] == cti_type:
                    res[i["id"]] = {"ok": True, "remote_id": f"etc/lists/{name}"}
        except WazuhError as exc:
            for i in items:
                if i["ioc_type"] == cti_type:
                    res[i["id"]] = {"ok": False, "error": str(exc)}
    intstate.put(PREFIX, {"restart_required": True})
    return res


def restart_manager(session=None) -> dict[str, Any]:
    api = WazuhAPI(session=session)
    body = api.restart()
    intstate.put(PREFIX, {"restart_required": False})
    return {"ok": True, "message": "Pedido de reinício enviado ao manager do Wazuh.", "response": {"message": body.get("message")}, "calls": api.calls}


def rules_guide() -> dict[str, Any]:
    p = settings()["list_prefix"]
    rules = f"""<!-- /var/ossec/etc/rules/local_rules.xml (exemplo; ajuste campos e níveis ao seu ambiente) -->
<group name="cti,">
  <rule id="100900" level="10">
    <if_group>web|firewall|ids</if_group>
    <list field="srcip" lookup="address_match_key">etc/lists/{p}_ip</list>
    <description>CTI: IP de origem presente na lista de IOCs do CTI</description>
  </rule>
  <rule id="100901" level="12">
    <if_group>syscheck</if_group>
    <list field="sha256_after" lookup="match_key">etc/lists/{p}_hash</list>
    <description>CTI: arquivo com hash presente na lista de IOCs do CTI</description>
  </rule>
</group>"""
    ossec = "\n".join(f"  <list>etc/lists/{p}_{t}</list>" for t in LIST_TYPES)
    return {"lists": [f"etc/lists/{p}_{t}" for t in LIST_TYPES],
            "ossec_conf": f"<!-- /var/ossec/etc/ossec.conf, dentro de <ruleset> -->\n{ossec}", "rules_xml": rules,
            "restart_command": "sudo systemctl restart wazuh-manager", "restart_api": "PUT /manager/restart (botão com confirmação)",
            "note": "Listas CDB novas ou alteradas só valem após reiniciar o manager. O CTI nunca reinicia sozinho. Validar com a versão instalada."}


def status() -> dict[str, Any]:
    from .vault import get_runtime_secret, is_unlocked
    st = settings()
    unlocked = is_unlocked()
    return {"name": "Wazuh", "vault_unlocked": unlocked, "settings": {k: st.get(k) for k in DEFAULTS},
            "api_configured": bool(st.get("api_url") and unlocked and get_runtime_secret(API_SECRET)),
            "indexer_configured": bool(st.get("indexer_url") and unlocked and get_runtime_secret(IDX_SECRET)),
            "secrets": [API_SECRET, IDX_SECRET], "paths": PATHS, "fields": FIELDS, "restart_required": bool(st.get("restart_required")),
            "verify_tls": _verify() is not False, "internal_allowlist": egress.internal_allowlist(),
            "last_test": st.get("last_test"), "last_alerts": st.get("last_alerts"), "last_push": st.get("last_push"),
            "last_error": st.get("last_error"), "simulated_note": "Contrato validado só com respostas SIMULADAS — validar com a versão instalada."}


def reset_tokens() -> None:
    with _tok_lock:
        _tokens.clear()

