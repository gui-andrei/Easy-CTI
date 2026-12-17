"""notify (ProjectDiscovery, MIT) — alertas do CTI para Teams, Slack, Discord e e-mail (v2.4.0, etapa 4).

**Desligado por padrão.** Nada é enviado até o administrador ligar a chave geral, escolher os eventos e os canais:

* eventos: ``critical_finding`` (achado CRÍTICO novo na varredura ativa ou no tlsx), ``brand_high`` (item 🆕 de risco
  ALTO no monitoramento de marca, redes sociais ou vazamentos) e ``sighting`` (IOC conhecido avistado pelo
  CrowdStrike Falcon ou pelo Wazuh);
* canais: webhooks do Teams/Slack/Discord e SMTP — URLs e senha **só no cofre**; o CTI gera o ``provider-config.yaml``
  do notify numa pasta temporária 0700 (arquivo 0600) e apaga ao terminar; nada vai na linha de comando;
* limite de taxa (mensagens por hora, padrão 10), deduplicação por evento+item (o mesmo item nunca é notificado duas
  vezes), lote de até 10 itens por mensagem;
* a mensagem leva só título, ativo, severidade e o rótulo do evento — **nunca segredos nem evidência bruta**; itens
  TLP:RED viram apenas "1 item TLP:RED — consulte o painel"; texto passa por redação;
* botão **Enviar teste** (administrador) e auditoria de cada envio/teste.
Opções do notify e formato do provider-config conferidos na documentação pública — **validar com a versão instalada**.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from . import egress, intstate, pdtools
from .db import connection, utcnow

CHANNELS = {"teams": ("NOTIFY_TEAMS_WEBHOOK", "Microsoft Teams (webhook de entrada/fluxo)"),
            "slack": ("NOTIFY_SLACK_WEBHOOK", "Slack (incoming webhook)"),
            "discord": ("NOTIFY_DISCORD_WEBHOOK", "Discord (webhook do canal)"),
            "email": ("NOTIFY_SMTP_CREDENTIALS", "E-mail (SMTP; usuário:senha no cofre)")}
EVENTS = {"critical_finding": "Achado crítico novo (varredura ativa / tlsx)",
          "brand_high": "Item 🆕 de risco alto (marca, redes sociais, vazamentos)",
          "sighting": "Avistamento de IOC conhecido (Falcon / Wazuh)"}
DEFAULTS = {"enabled": False, "events": {k: False for k in EVENTS}, "channels": {k: False for k in CHANNELS},
            "rate_limit_per_hour": 10, "max_items_per_message": 10, "smtp_server": "", "smtp_port": 587, "smtp_from": "",
            "smtp_to": [], "subject": "[CTI] Alerta"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS notify_events (
 id TEXT PRIMARY KEY, event TEXT NOT NULL, item_key TEXT NOT NULL, created_at TEXT NOT NULL, message_id TEXT
);
CREATE INDEX IF NOT EXISTS notify_events_key ON notify_events(event, item_key);
CREATE TABLE IF NOT EXISTS notify_messages (
 id TEXT PRIMARY KEY, event TEXT NOT NULL, created_at TEXT NOT NULL, status TEXT NOT NULL, channels TEXT NOT NULL,
 items INTEGER NOT NULL DEFAULT 0, preview TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', actor TEXT
);
"""
SYNC = False  # testes/harness: envia na mesma thread
VALIDATE_NOTE = "Opções do notify (-provider-config, -data, -bulk, -provider) e chaves do provider-config conferidas na documentação pública — validar com a versão instalada."
TLP_ORDER = {"TLP:CLEAR": 0, "TLP:WHITE": 0, "TLP:GREEN": 1, "TLP:AMBER": 2, "TLP:AMBER+STRICT": 3, "TLP:RED": 4}
_URL_QS = re.compile(r"(https?://[^\s?#]+)[?#]\S*")
_lock = threading.Lock()


def _db(fn):
    with connection() as c:
        c.executescript(SCHEMA)
        return fn(c)


def get_settings() -> dict[str, Any]:
    s = intstate.get("notify", DEFAULTS)
    s["events"] = {**DEFAULTS["events"], **{k: bool(v) for k, v in (s.get("events") or {}).items() if k in EVENTS}}
    s["channels"] = {**DEFAULTS["channels"], **{k: bool(v) for k, v in (s.get("channels") or {}).items() if k in CHANNELS}}
    return s


EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")


def save_settings(values: dict[str, Any], actor: str | None = None) -> dict[str, Any]:
    from . import spiderfoot as sf
    clean: dict[str, Any] = {}
    if "enabled" in values:
        clean["enabled"] = bool(values["enabled"])
    if isinstance(values.get("events"), dict):
        clean["events"] = {k: bool(v) for k, v in values["events"].items() if k in EVENTS}
    if isinstance(values.get("channels"), dict):
        clean["channels"] = {k: bool(v) for k, v in values["channels"].items() if k in CHANNELS}
    if "rate_limit_per_hour" in values:
        try:
            clean["rate_limit_per_hour"] = max(1, min(120, int(values["rate_limit_per_hour"])))
        except (TypeError, ValueError) as exc:
            raise ValueError("Limite por hora inválido (1 a 120).") from exc
    if "smtp_server" in values:
        v = str(values["smtp_server"] or "").strip().lower()
        if v and not HOST_RE.fullmatch(v):
            raise ValueError("Servidor SMTP inválido (somente o nome do host, ex.: smtp.example.com).")
        clean["smtp_server"] = v
    if "smtp_port" in values:
        try:
            p = int(values["smtp_port"])
        except (TypeError, ValueError) as exc:
            raise ValueError("Porta SMTP inválida.") from exc
        if p not in (25, 465, 587, 2525):
            raise ValueError("Porta SMTP inválida (25, 465, 587 ou 2525).")
        clean["smtp_port"] = p
    if "smtp_from" in values:
        v = str(values["smtp_from"] or "").strip()
        if v and not EMAIL_RE.fullmatch(v):
            raise ValueError("Remetente inválido.")
        clean["smtp_from"] = v
    if "smtp_to" in values:
        raw = values["smtp_to"] if isinstance(values["smtp_to"], list) else re.split(r"[,;\s]+", str(values["smtp_to"] or ""))
        to = [x.strip() for x in raw if x and x.strip()][:10]
        if any(not EMAIL_RE.fullmatch(x) for x in to):
            raise ValueError("Destinatário de e-mail inválido.")
        clean["smtp_to"] = to
    if "subject" in values:
        clean["subject"] = re.sub(r"[\r\n\x00-\x1f]", " ", str(values["subject"] or ""))[:120] or DEFAULTS["subject"]
    merged = {**get_settings(), **clean}
    if merged["enabled"] and not any(merged["channels"].values()):
        raise ValueError("Para ligar as notificações, escolha pelo menos um canal.")
    intstate.put("notify", clean)
    sf.audit("notify: configuração", None, "ok", json.dumps(clean, ensure_ascii=False)[:900], actor)
    return get_settings()


# ----------------------------------------------------------------------------- provider-config (do cofre)
def _secret(name: str) -> str:
    from .vault import get_runtime_secret, is_unlocked
    return get_runtime_secret(name) if is_unlocked() else ""


def _check_webhook(url: str, channel: str) -> str:
    try:
        return egress.validate_url(url, check_dns=False)
    except egress.EgressError as exc:
        raise ValueError(f"Webhook do {channel} recusado pela política de saída: {exc}") from None


def provider_config(channels: list[str], cfg: dict[str, Any]) -> tuple[str, list[str], list[str]]:
    """YAML do notify para os canais pedidos com segredo no cofre → (yaml, canais usados, segredos para redação)."""
    parts, used, secrets = [], [], []
    q = json.dumps
    for ch in channels:
        val = _secret(CHANNELS[ch][0])
        if not val:
            continue
        if ch == "email":
            if not (cfg.get("smtp_server") and cfg.get("smtp_from") and cfg.get("smtp_to")):
                continue
            user, _, pwd = val.partition(":")
            secrets += [pwd]
            parts.append("smtp:\n  - id: \"cti-email\"\n"
                         f"    smtp_server: {q(cfg['smtp_server'])}\n    smtp_username: {q(user)}\n    smtp_password: {q(pwd)}\n"
                         f"    from_address: {q(cfg['smtp_from'])}\n    smtp_cc:\n" + "".join(f"      - {q(t)}\n" for t in cfg["smtp_to"]) +
                         f"    smtp_format: \"{{{{data}}}}\"\n    subject: {q(cfg.get('subject') or DEFAULTS['subject'])}\n    smtp_html: false\n")
        else:
            url = _check_webhook(val, ch)
            secrets.append(url)
            key = {"teams": "teams_webhook_url", "slack": "slack_webhook_url", "discord": "discord_webhook_url"}[ch]
            extra = {"slack": "    slack_username: \"CTI\"\n", "discord": "    discord_username: \"CTI\"\n"}.get(ch, "")
            parts.append(f"{ch}:\n  - id: \"cti-{ch}\"\n    {key}: {q(url)}\n{extra}    {ch}_format: \"{{{{data}}}}\"\n")
        used.append(ch)
    return "".join(parts), used, secrets


def cmd_notify(provider_file: str, data_file: str, channels: list[str]) -> list[str]:
    providers = ",".join("smtp" if c == "email" else c for c in channels)
    return ["-provider-config", provider_file, "-data", data_file, "-bulk", "-provider", providers, "-silent", "-char-limit", "3500", "-rl", "1"]


# ----------------------------------------------------------------------------- mensagens (sem segredos, sem evidência bruta)
def _clean(text: Any, n: int = 160) -> str:
    t = re.sub(r"[\x00-\x1f]", " ", str(text or ""))
    t = _URL_QS.sub(r"\1", t)  # remove query string/fragmento (tokens costumam vir ali)
    return egress.redact(t)[:n].strip()


def compose(event: str, items: list[dict[str, Any]], context: str | None = None, max_items: int = 10) -> str:
    head = {"critical_finding": "🔴 Achado crítico novo", "brand_high": "🆕 Item de risco alto", "sighting": "👁️ IOC conhecido avistado",
            "test": "✅ Teste do CTI"}.get(event, "Alerta do CTI")
    lines = [f"[CTI] {head}" + (f" — {_clean(context, 80)}" if context else "")]
    red = 0
    shown = 0
    for it in items:
        if TLP_ORDER.get(str(it.get("tlp") or "TLP:AMBER").upper(), 2) >= 4:
            red += 1
            continue
        if shown >= max_items:
            continue
        shown += 1
        bits = [_clean(it.get("title"), 140)]
        where = _clean(it.get("asset"), 80) + (f":{int(it['port'])}" if str(it.get("port") or "").isdigit() else "")
        if where:
            bits.append(where)
        for k in ("severity", "label", "source"):
            if it.get(k):
                bits.append(_clean(it[k], 60))
        lines.append("• " + " · ".join(b for b in bits if b))
    rest = len(items) - red - shown
    if rest > 0:
        lines.append(f"… e mais {rest} item(ns).")
    if red:
        lines.append(f"{red} item(ns) TLP:RED — consulte o painel (detalhes não são enviados).")
    lines.append("Detalhes e evidências somente no painel do CTI. Mensagem automática; não responda.")
    return "\n".join(lines)[:3000]


# ----------------------------------------------------------------------------- envio
def _record_message(mid: str, event: str, status: str, channels: list[str], n: int, preview: str, detail: str = "", actor: str | None = None):
    _db(lambda c: c.execute("INSERT OR REPLACE INTO notify_messages(id,event,created_at,status,channels,items,preview,detail,actor) VALUES (?,?,?,?,?,?,?,?,?)",
                            (mid, event, utcnow(), status, ",".join(channels), n, preview[:1200], detail[:500], actor)))


def _sent_last_hour() -> int:
    since = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(timespec="seconds")
    return _db(lambda c: c.execute("SELECT COUNT(*) FROM notify_messages WHERE status='enviado' AND event<>'test' AND created_at>=?",
                                   (since,)).fetchone()[0])


def _send(mid: str, event: str, text: str, channels: list[str], n: int, actor: str | None) -> dict[str, Any]:
    from . import spiderfoot as sf
    cfg = get_settings()
    try:
        yaml, used, secrets = provider_config(channels, cfg)
    except ValueError as exc:
        detail = str(exc)[:300]
        _record_message(mid, event, "erro", channels, n, text, detail, actor)
        sf.audit("notify: envio" if event != "test" else "notify: enviar teste", event, "erro", detail, actor)
        return {"id": mid, "status": "erro", "detail": detail, "channels": []}
    if not used:
        detail = "nenhum canal com segredo no cofre (ou cofre bloqueado / SMTP incompleto)"
        _record_message(mid, event, "não enviado", channels, n, text, detail, actor)
        sf.audit("notify: envio", event, "não enviado", detail, actor)
        return {"id": mid, "status": "não enviado", "detail": detail, "channels": []}
    try:
        with pdtools.private_files(mid, {"provider-config.yaml": yaml, "mensagem.txt": text}) as files:
            code, out, err = pdtools.run("notify", cmd_notify(files["provider-config.yaml"], files["mensagem.txt"], used), 120)
        if code != 0:
            raise pdtools.ToolError(f"notify terminou com código {code}: {egress.redact(err.strip()[-300:], *secrets) or 'sem detalhes'}")
        status, detail = "enviado", f"canais: {', '.join(used)}"
    except pdtools.ToolMissing as exc:
        status, detail = "não enviado", egress.redact(str(exc), *secrets)[:300]
    except (pdtools.ToolError, OSError) as exc:
        status, detail = "erro", egress.redact(str(exc), *secrets)[:300]
    _record_message(mid, event, status, used, n, text, detail, actor)
    sf.audit("notify: envio" if event != "test" else "notify: enviar teste", event, status, detail, actor)
    return {"id": mid, "status": status, "detail": detail, "channels": used}


def emit(event: str, items: list[dict[str, Any]], context: str | None = None) -> dict[str, Any]:
    """Gatilho chamado pelos módulos (varredura, marca, avistamentos). Só envia o que o administrador ligou."""
    if event not in EVENTS or not items:
        return {"status": "ignorado"}
    cfg = get_settings()
    if not cfg["enabled"] or not cfg["events"].get(event):
        return {"status": "desligado"}
    channels = [c for c, on in cfg["channels"].items() if on]
    if not channels:
        return {"status": "sem canal"}
    with _lock:
        def fresh(c):
            out = []
            for it in items:
                key = hashlib.sha256(str(it.get("key") or it.get("title")).encode()).hexdigest()[:32]
                if not c.execute("SELECT 1 FROM notify_events WHERE event=? AND item_key=?", (event, key)).fetchone():
                    out.append((key, it))
            return out
        new = _db(fresh)
        if not new:
            return {"status": "duplicado"}
        mid = uuid.uuid4().hex[:16]
        text = compose(event, [it for _k, it in new], context, int(cfg.get("max_items_per_message") or 10))
        _db(lambda c: [c.execute("INSERT OR IGNORE INTO notify_events(id,event,item_key,created_at,message_id) VALUES (?,?,?,?,?)",
                                 (f"{event}:{k}", event, k, utcnow(), mid)) for k, _it in new])
        if _sent_last_hour() >= int(cfg["rate_limit_per_hour"]):
            from . import spiderfoot as sf
            _record_message(mid, event, "suprimido (limite)", channels, len(new), text, f"limite de {cfg['rate_limit_per_hour']} mensagem(ns)/hora")
            sf.audit("notify: envio", event, "suprimido", f"limite de {cfg['rate_limit_per_hour']}/h; {len(new)} item(ns)", None)
            return {"id": mid, "status": "suprimido (limite)"}
    if SYNC:
        return _send(mid, event, text, channels, len(new), None)
    threading.Thread(target=_send, args=(mid, event, text, channels, len(new), None), daemon=True, name=f"cti-notify-{mid}").start()
    return {"id": mid, "status": "enviando", "items": len(new)}


def emit_safe(event: str, items: list[dict[str, Any]], context: str | None = None) -> dict[str, Any]:
    """Versão que nunca lança erro (usada pelos coletores: notificação não pode interromper a coleta)."""
    try:
        return emit(event, items, context)
    except Exception as exc:  # noqa: BLE001
        return {"status": "erro", "detail": type(exc).__name__}


def brand_items(items: list[dict[str, Any]], source: str) -> list[dict[str, Any]]:
    """Itens 🆕 de risco ALTO (monitoramento de marca, redes sociais, vazamentos) → itens de notificação."""
    out = []
    for i in items:
        if i.get("new") and i.get("severity") == "alto":
            out.append({"key": f"{source}:{i.get('id')}", "title": i.get("title") or i.get("handle") or i.get("name") or i.get("url") or "item",
                        "asset": i.get("platform") or i.get("outlet") or i.get("source") or "", "severity": "alto", "source": source,
                        "tlp": i.get("tlp") or "TLP:AMBER"})
    return out


def send_test(channels: list[str] | None = None, actor: str | None = None) -> dict[str, Any]:
    cfg = get_settings()
    chosen = [c for c in (channels or [c for c, on in cfg["channels"].items() if on] or list(CHANNELS)) if c in CHANNELS]
    text = compose("test", [{"title": "Mensagem de teste — nenhuma informação sensível é enviada", "severity": "informativo"}],
                   f"enviada por {actor or 'administrador'}")
    return _send(uuid.uuid4().hex[:16], "test", text, chosen, 1, actor)


def messages(limit: int = 100) -> list[dict[str, Any]]:
    return _db(lambda c: [dict(r) for r in c.execute("SELECT * FROM notify_messages ORDER BY created_at DESC LIMIT ?", (max(1, min(1000, int(limit))),))])


def status() -> dict[str, Any]:
    from .vault import is_unlocked
    unlocked = is_unlocked()
    cfg = get_settings()
    ch = {c: {"label": label, "secret": sec, "enabled": cfg["channels"][c], "configured": bool(_secret(sec)) if unlocked else None}
          for c, (sec, label) in CHANNELS.items()}
    msgs = messages(200)
    return {"tool": pdtools.status()["notify"], "settings": cfg, "channels": ch, "events": EVENTS, "vault_unlocked": unlocked,
            "sent_last_hour": _sent_last_hour(), "by_status": {k: sum(m["status"] == k for m in msgs) for k in ("enviado", "erro", "não enviado", "suprimido (limite)")},
            "last": msgs[0] if msgs else None, "note": VALIDATE_NOTE,
            "rules": ["Desligado por padrão; cada evento e cada canal é ligado pelo administrador",
                      "Mensagens sem segredos e sem evidência bruta; TLP:RED nunca detalhado",
                      f"Limite de {cfg['rate_limit_per_hour']} mensagem(ns) por hora; o mesmo item nunca é notificado duas vezes"]}
