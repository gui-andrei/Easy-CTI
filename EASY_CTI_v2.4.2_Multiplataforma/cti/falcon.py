"""CrowdStrike Falcon (v2.4.0, etapa 3) — ver docs/CROWDSTRIKE.md. **Contrato SIMULADO nos testes; validar com o seu tenant.**

* OAuth2 *client credentials*: ``POST /oauth2/token`` (client id/secret no cofre, ``FALCON_CLIENT_CREDENTIALS`` =
  ``client_id:client_secret``); token guardado só em memória e renovado antes de expirar ou após um 401.
* Nuvem selecionável: US-1, US-2, EU-1, US-GOV-1 (URLs base abaixo).
* IOC Management (``/iocs/entities/indicators/v1``: POST cria, PATCH atualiza, DELETE remove;
  ``/iocs/queries/indicators/v1`` busca): enviado **somente** a partir da fila de aprovação (``cti.push_queue``).
  Ação ``detect`` por padrão; ``prevent`` só para hashes e só com aprovação explícita do administrador por IOC.
  ``expiration`` = ``valid_until`` do decaimento; severidade pelo score atual.
* Alerts (``/alerts/queries/alerts/v2`` + ``/alerts/entities/alerts/v2``), janela limitada (1–168 h) → avistamentos.
* 429: respeita ``X-RateLimit-RetryAfter``/``Retry-After`` (até 2 novas tentativas curtas), depois erro explicado.
* Erros em pt-BR, segredos e tokens sempre redigidos.
"""
from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from . import egress, intstate

CLOUDS = {"US-1": "https://api.crowdstrike.com", "US-2": "https://api.us-2.crowdstrike.com",
          "EU-1": "https://api.eu-1.crowdstrike.com", "US-GOV-1": "https://api.laggar.gcw.crowdstrike.com"}
SECRET = "FALCON_CLIENT_CREDENTIALS"
PREFIX = "falcon"
DEFAULTS = {"cloud": "US-1", "default_action": "detect", "platforms": ["windows", "mac", "linux"], "alerts_hours": 24,
            "source_label": "CTI local", "tags": ["cti-local"]}
TYPE_MAP = {"ipv4": "ipv4", "ipv6": "ipv6", "domain": "domain", "md5": "md5", "sha256": "sha256"}
HASH_TYPES = ("md5", "sha256")
PATHS = {"token": "/oauth2/token", "indicators": "/iocs/entities/indicators/v1", "query": "/iocs/queries/indicators/v1",
         "alerts_query": "/alerts/queries/alerts/v2", "alerts_entities": "/alerts/entities/alerts/v2"}
_sleep = time.sleep
_tok_lock = threading.Lock()
_tokens: dict[tuple[str, str], tuple[str, float]] = {}


class FalconError(RuntimeError):
    pass


def settings() -> dict[str, Any]:
    return intstate.get(PREFIX, DEFAULTS)


def save_settings(values: dict[str, Any]) -> dict[str, Any]:
    cur = settings()
    if "cloud" in values and values["cloud"] not in CLOUDS:
        raise ValueError("Nuvem inválida (US-1, US-2, EU-1 ou US-GOV-1).")
    if "default_action" in values and values["default_action"] not in ("detect", "no_action"):
        raise ValueError("Ação padrão deve ser detect ou no_action (prevent só por aprovação individual).")
    if "platforms" in values:
        p = [x for x in values["platforms"] or [] if x in ("windows", "mac", "linux")]
        if not p:
            raise ValueError("Escolha ao menos uma plataforma.")
        values["platforms"] = p
    if "alerts_hours" in values and not 1 <= int(values["alerts_hours"]) <= 168:
        raise ValueError("Janela de alertas entre 1 e 168 horas.")
    keep = {k: values[k] for k in ("cloud", "default_action", "platforms", "alerts_hours") if k in values}
    intstate.put(PREFIX, keep)
    return {**cur, **keep}


def severity(score: float) -> str:
    s = float(score or 0)
    return "critical" if s >= 85 else "high" if s >= 70 else "medium" if s >= 50 else "low" if s >= 30 else "informational"


def falcon_type(cti_type: str, value: str) -> str | None:
    """Tipo do Falcon para um IOC do CTI (None = não suportado pela IOC Management: URL, e-mail, SHA-1)."""
    if cti_type == "ip":
        return "ipv6" if ":" in value else "ipv4"
    if cti_type == "domain":
        return "domain"
    if cti_type == "hash":
        return {32: "md5", 64: "sha256"}.get(len(value))
    return None


def _creds() -> tuple[str, str]:
    from .vault import get_runtime_secret, is_unlocked
    if not is_unlocked():
        raise FalconError("Cofre bloqueado: abra o cofre para usar as credenciais do Falcon.")
    raw = get_runtime_secret(SECRET)
    cid, _, sec = raw.partition(":")
    if not cid or not sec:
        raise FalconError("Credenciais do Falcon ausentes no cofre (FALCON_CLIENT_CREDENTIALS = client_id:client_secret).")
    return cid.strip(), sec.strip()


class FalconClient:
    def __init__(self, cloud: str | None = None, client_id: str | None = None, client_secret: str | None = None, session=None):
        self.cloud = cloud or settings()["cloud"]
        if self.cloud not in CLOUDS:
            raise FalconError("Nuvem do Falcon inválida.")
        self.base = CLOUDS[self.cloud]
        if client_id is None:
            client_id, client_secret = _creds()
        self.cid, self._sec, self.session = client_id, client_secret or "", session
        self.calls: list[str] = []

    def _secrets(self) -> tuple[str, ...]:
        tok = _tokens.get((self.cloud, self.cid), ("", 0))[0]
        return (self._sec, tok, self.cid)

    def token(self, force: bool = False) -> str:
        key = (self.cloud, self.cid)
        with _tok_lock:
            cur = _tokens.get(key)
            if cur and not force and cur[1] - 60 > time.time():
                return cur[0]
        r = egress.request("POST", self.base + PATHS["token"], session=self.session, data={"client_id": self.cid, "client_secret": self._sec},
                           headers={"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"},
                           secrets=(self._sec, self.cid), check_dns=False)
        self.calls.append("POST " + PATHS["token"])
        if r.status_code in (400, 401, 403):
            raise FalconError(f"Falcon recusou as credenciais OAuth2 (HTTP {r.status_code}). Confira client id/secret, escopos da API e a nuvem.")
        if r.status_code == 429:
            raise FalconError("Limite de requisições do Falcon atingido ao obter o token (HTTP 429).")
        if r.status_code >= 400:
            raise FalconError(f"Falha ao obter token do Falcon (HTTP {r.status_code}).")
        try:
            body = r.json()
            tok, ttl = body["access_token"], int(body.get("expires_in") or 1799)
        except (ValueError, KeyError, TypeError):
            raise FalconError("Resposta de token do Falcon inesperada.") from None
        with _tok_lock:
            _tokens[key] = (tok, time.time() + ttl)
        return tok

    def call(self, method: str, path: str, params: Any = None, body: Any = None) -> dict[str, Any]:
        refreshed, retries = False, 0
        while True:
            tok = self.token()
            try:
                r = egress.request(method, self.base + path, session=self.session, params=params, json_body=body,
                                   headers={"Authorization": f"Bearer {tok}", "Accept": "application/json"}, secrets=self._secrets(),
                                   check_dns=False)
            except egress.EgressError as exc:
                raise FalconError(f"Falcon: {exc}") from None
            self.calls.append(f"{method} {path}")
            if r.status_code == 401 and not refreshed:
                refreshed = True
                self.token(force=True)
                continue
            if r.status_code == 429:
                wait = r.headers.get("x-ratelimit-retryafter") or r.headers.get("retry-after") or "2"
                try:
                    w = float(wait)
                    w = w - time.time() if w > 1e9 else w
                except ValueError:
                    w = 2
                if retries < 2 and w <= 10:
                    retries += 1
                    _sleep(max(0.0, w))
                    continue
                raise FalconError("Limite de requisições do Falcon atingido (HTTP 429). Tente novamente em instantes.")
            try:
                data = r.json() if r.content else {}
            except ValueError:
                data = {}
            if r.status_code >= 400:
                msgs = "; ".join(str(e.get("message") or e.get("code"))[:160] for e in (data.get("errors") or []) if isinstance(e, dict))
                hint = {403: " (o client da API precisa dos escopos IOC Management e Alerts)", 404: " (rota não encontrada — validar com a versão da API)"}
                raise FalconError(egress.redact(f"Falcon respondeu HTTP {r.status_code}{hint.get(r.status_code, '')}"
                                                f"{': ' + msgs if msgs else ''}", *self._secrets()))
            return data

    # ------------------------------------------------------------------ IOC Management
    def test(self) -> dict[str, Any]:
        data = self.call("GET", PATHS["query"], params={"limit": 1})
        total = ((data.get("meta") or {}).get("pagination") or {}).get("total")
        return {"ok": True, "cloud": self.cloud, "base_url": self.base, "indicators_total": total, "calls": self.calls}

    def find(self, ftype: str, value: str) -> str | None:
        data = self.call("GET", PATHS["query"], params={"filter": f"type:'{ftype}'+value:'{value}'", "limit": 1})
        res = data.get("resources") or []
        return str(res[0]) if res else None


def indicator(item: dict[str, Any]) -> dict[str, Any]:
    st = settings()
    ind = {"type": item["ioc_kind"], "value": item["value"], "action": item["action"], "platforms": st["platforms"],
           "applied_globally": True, "source": st["source_label"], "tags": st["tags"],
           "description": f"CTI local · score {item.get('score')} · fila #{item['id']}"[:200]}
    if item["action"] != "no_action":
        ind["severity"] = item.get("severity") or "medium"
    if item.get("expiration"):
        ind["expiration"] = item["expiration"]
    return ind


def build_requests(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Requisições exatas que seriam enviadas (prévia dry-run; sem credenciais)."""
    st = settings()
    base = CLOUDS[st["cloud"]]
    adds = [indicator(i) for i in items if i["op"] == "add"]
    upd = [{"id": i.get("remote_id") or "<id a localizar>", "expiration": i.get("expiration"), "severity": i.get("severity")}
           for i in items if i["op"] == "update"]
    rem = [i.get("remote_id") or f"<id de {i['value']}>" for i in items if i["op"] == "remove"]
    out = []
    if adds:
        out.append({"method": "POST", "url": base + PATHS["indicators"], "body": {"comment": "Enviado pela fila de aprovação do CTI local",
                                                                                 "indicators": adds}})
    if upd:
        out.append({"method": "PATCH", "url": base + PATHS["indicators"], "body": {"comment": "Validade sincronizada com o decaimento",
                                                                                  "indicators": upd}})
    if rem:
        out.append({"method": "DELETE", "url": base + PATHS["indicators"], "params": {"ids": rem}, "body": None})
    return out


def push(items: list[dict[str, Any]], session=None) -> dict[int, dict[str, Any]]:
    """Envia itens APROVADOS. Devolve {id_da_fila: {ok, remote_id?, error?}}."""
    cl = FalconClient(session=session)
    res: dict[int, dict[str, Any]] = {}
    adds = [i for i in items if i["op"] == "add"]
    for start in range(0, len(adds), 100):
        chunk = adds[start:start + 100]
        try:
            data = cl.call("POST", PATHS["indicators"], body={"comment": "Enviado pela fila de aprovação do CTI local",
                                                               "indicators": [indicator(i) for i in chunk]})
            by = {(str(r.get("type")), str(r.get("value")).lower()): r for r in data.get("resources") or [] if isinstance(r, dict)}
            for i in chunk:
                r = by.get((i["ioc_kind"], i["value"].lower()))
                if r and r.get("id") and not r.get("message_type") == "error":
                    res[i["id"]] = {"ok": True, "remote_id": str(r["id"])}
                else:
                    msg = (r or {}).get("message") or "sem confirmação do Falcon para este IOC"
                    res[i["id"]] = {"ok": False, "error": egress.redact(msg)[:200]}
        except FalconError as exc:
            for i in chunk:
                res[i["id"]] = {"ok": False, "error": str(exc)}
    for i in [i for i in items if i["op"] in ("update", "remove")]:
        try:
            rid = i.get("remote_id") or cl.find(i["ioc_kind"], i["value"])
            if not rid:
                res[i["id"]] = {"ok": i["op"] == "remove", "error": None if i["op"] == "remove" else "IOC não encontrado no Falcon",
                                "note": "já ausente no Falcon"}
                continue
            if i["op"] == "update":
                cl.call("PATCH", PATHS["indicators"], body={"comment": "Validade sincronizada com o decaimento",
                                                             "indicators": [{"id": rid, "expiration": i.get("expiration"), "severity": i.get("severity")}]})
            else:
                cl.call("DELETE", PATHS["indicators"], params={"ids": rid})
            res[i["id"]] = {"ok": True, "remote_id": rid}
        except FalconError as exc:
            res[i["id"]] = {"ok": False, "error": str(exc)}
    return res


# ------------------------------------------------------------------ Alerts → avistamentos
def _alert_iocs(a: dict[str, Any]) -> list[tuple[str, str]]:
    out = []
    for k, t in (("sha256", "sha256"), ("md5", "md5")):
        v = a.get(k)
        if isinstance(v, str) and v:
            out.append((t, v.lower()))
    it, iv = str(a.get("ioc_type") or "").lower(), a.get("ioc_value")
    if iv:
        t = {"hash_sha256": "sha256", "sha256": "sha256", "hash_md5": "md5", "md5": "md5", "domain": "domain", "ipv4": "ipv4", "ipv6": "ipv6"}.get(it)
        if t:
            out.append((t, str(iv).lower()))
    for net in a.get("network_accesses") or []:
        if isinstance(net, dict) and net.get("remote_address"):
            out.append(("ipv4" if ":" not in str(net["remote_address"]) else "ipv6", str(net["remote_address"])))
    return list(dict.fromkeys(out))


def import_alerts(hours: int | None = None, limit: int = 200, session=None) -> dict[str, Any]:
    from . import sightings
    from .normalization import normalize
    hours = int(hours or settings()["alerts_hours"])
    if not 1 <= hours <= 168:
        raise ValueError("Janela de alertas entre 1 e 168 horas.")
    limit = max(1, min(1000, int(limit)))
    cl = FalconClient(session=session)
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    q = cl.call("GET", PATHS["alerts_query"], params={"filter": f"created_timestamp:>'{since}'", "limit": limit, "sort": "created_timestamp.desc"})
    ids = [str(x) for x in (q.get("resources") or [])][:limit]
    alerts = []
    for start in range(0, len(ids), 100):
        data = cl.call("POST", PATHS["alerts_entities"], body={"composite_ids": ids[start:start + 100]})
        alerts += [a for a in data.get("resources") or [] if isinstance(a, dict)]
    groups: dict[tuple[str, str, str], dict[str, Any]] = {}
    for a in alerts:
        host = (a.get("device") or {}).get("hostname") or a.get("hostname") or ""
        when = a.get("created_timestamp") or a.get("timestamp")
        for t, v in _alert_iocs(a):
            try:
                ioc = normalize(v)
            except ValueError:
                continue
            key = (ioc.type, ioc.value, str(host))
            g = groups.setdefault(key, {"type": ioc.type, "value": ioc.value, "host": host, "count": 0, "first_seen": when, "last_seen": when,
                                        "alert_ids": [], "evidence": ""})
            g["count"] += 1
            g["alert_ids"].append(a.get("composite_id") or a.get("id"))
            if when:
                g["first_seen"] = min(g["first_seen"] or when, when)
                g["last_seen"] = max(g["last_seen"] or when, when)
            tech = " / ".join(x for x in (a.get("tactic"), a.get("technique")) if x)
            g["evidence"] = f"Alerta Falcon {a.get('severity_name') or a.get('severity') or ''} {tech}".strip()[:300]
    out = sightings.record("falcon", list(groups.values()), window=f"últimas {hours} h")
    res = {"window_hours": hours, "since": since, "alerts": len(alerts), "iocs_in_alerts": len(groups), **out, "calls": cl.calls}
    intstate.mark(PREFIX, "alerts", True, {k: res[k] for k in ("alerts", "sightings", "unknown")})
    return res


def status() -> dict[str, Any]:
    from .vault import get_runtime_secret, is_unlocked
    st = settings()
    configured = bool(is_unlocked() and get_runtime_secret(SECRET))
    return {"name": "CrowdStrike Falcon", "configured": configured, "vault_unlocked": is_unlocked(), "secret": SECRET, "cloud": st["cloud"],
            "base_url": CLOUDS[st["cloud"]], "clouds": CLOUDS, "settings": st, "paths": PATHS,
            "state": "configurado" if configured else "credencial ausente ou cofre bloqueado",
            "last_test": st.get("last_test"), "last_alerts": st.get("last_alerts"), "last_push": st.get("last_push"),
            "last_error": st.get("last_error"), "simulated_note": "Contrato validado só com respostas SIMULADAS — validar com a versão da API do seu tenant."}


def reset_tokens() -> None:
    with _tok_lock:
        _tokens.clear()
