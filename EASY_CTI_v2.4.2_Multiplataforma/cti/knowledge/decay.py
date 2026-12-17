"""Decaimento de score dos IOCs (v2.4.0, etapa 2) — ver docs/INFERENCIA_E_DECAIMENTO.md.

score_atual = score_original × 0,5^(idade / meia-vida), idade = agora − última evidência (último avistamento, última
investigação ou ``last_seen`` do observável). Meia-vida por tipo (padrões: IP 7 dias, URL 7, domínio 30, e-mail 30,
hash 180 — configuráveis). Observáveis sem score de ameaça (original abaixo do limite — ex.: ativos próprios do
inventário) ficam como ``sem_score`` e nunca entram nos feeds. O IOC **vence** quando o score atual cai abaixo do limite (padrão 20): ``valid_until`` =
última evidência + meia-vida × log2(original / limite). IOCs vencidos saem das exportações/feeds. Uma nova evidência
(avistamento ou investigação) **revaloriza** o IOC: a idade volta a zero e o contador de revalorizações sobe.
"""
from __future__ import annotations

import csv
import io
import json
import math
import os
from datetime import datetime, timedelta, timezone
from typing import Any

from . import stix
from .store import kb

TYPES = {"ipv4-addr": "ip", "ipv6-addr": "ip", "url": "url", "domain-name": "domain", "email-addr": "email", "file": "hash"}
DEFAULT_HALF_LIFE = {"ip": 7, "url": 7, "domain": 30, "email": 30, "hash": 180}
LABELS = {"ip": "IP", "url": "URL", "domain": "Domínio", "email": "E-mail", "hash": "Hash"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS ioc_decay (observable_id TEXT PRIMARY KEY, ioc_type TEXT NOT NULL, value TEXT NOT NULL,
 original_score INTEGER NOT NULL, base_time TEXT NOT NULL, status TEXT NOT NULL, revived_count INTEGER NOT NULL DEFAULT 0,
 last_revived_at TEXT, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS decay_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _dt(v: Any) -> datetime | None:
    if not v:
        return None
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _int_env(name: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(os.getenv(name, str(default)))))
    except ValueError:
        return default


def settings(s=None) -> dict[str, Any]:
    def go(st):
        st.c.executescript(SCHEMA)
        rows = {r[0]: r[1] for r in st.c.execute("SELECT key, value FROM decay_settings")}
        hl = {k: int(rows.get(f"half_life_{k}") or _int_env(f"CTI_DECAY_HALF_LIFE_{k.upper()}_DAYS", v, 1, 3650))
              for k, v in DEFAULT_HALF_LIFE.items()}
        return {"half_life_days": hl, "expire_score": int(rows.get("expire_score") or _int_env("CTI_DECAY_EXPIRE_SCORE", 20, 1, 99)),
                "labels": LABELS}
    if s is not None:
        return go(s)
    with kb() as st:
        return go(st)


def save_settings(values: dict[str, Any]) -> dict[str, Any]:
    clean: dict[str, str] = {}
    for k, v in (values.get("half_life_days") or {}).items():
        if k not in DEFAULT_HALF_LIFE:
            raise ValueError(f"Tipo de IOC desconhecido: {k}")
        v = int(v)
        if not 1 <= v <= 3650:
            raise ValueError("Meia-vida deve ficar entre 1 e 3650 dias.")
        clean[f"half_life_{k}"] = str(v)
    if values.get("expire_score") is not None:
        v = int(values["expire_score"])
        if not 1 <= v <= 99:
            raise ValueError("Limite de vencimento deve ficar entre 1 e 99.")
        clean["expire_score"] = str(v)
    with kb() as s:
        s.c.executescript(SCHEMA)
        s.c.executemany("INSERT INTO decay_settings(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        list(clean.items()))
    refresh()
    return settings()


def compute(original: float, base: datetime, half_life: float, expire: float, now: datetime | None = None) -> dict[str, Any]:
    now = now or _now()
    age = max(0.0, (now - base).total_seconds() / 86400)
    current = original * (0.5 ** (age / half_life))
    life = half_life * math.log2(original / expire) if original > expire else 0.0
    valid_until = base + timedelta(days=life)
    return {"current_score": round(current, 1), "age_days": round(age, 1), "valid_until": valid_until.isoformat(timespec="seconds"),
            "expired": current < expire}


def curve(original: float, half_life: float, expire: float, age_days: float, points: int = 24) -> list[dict[str, float]]:
    life = half_life * math.log2(original / expire) if original > expire else half_life
    span = max(life * 1.3, age_days * 1.1, half_life)
    return [{"day": round(span * i / points, 2), "score": round(original * 0.5 ** ((span * i / points) / half_life), 1)} for i in range(points + 1)]


def _evidence(s, oid: str, value: str, obj_row) -> tuple[int, datetime | None]:
    """Score original (maior evidência) e momento da última evidência do observável."""
    conf = int(obj_row["confidence"] or 0)
    times = [_dt(obj_row["last_seen"]), _dt(obj_row["modified"]) if not obj_row["last_seen"] else None]
    best = conf
    try:
        for score, created in s.c.execute("SELECT score, created_at FROM investigations WHERE lower(indicator)=lower(?)", (value,)):
            best = max(best, int(score or 0))
            times.append(_dt(created))
    except Exception:  # noqa: BLE001 - tabela ausente em bancos muito antigos
        pass
    for (ls,) in s.c.execute("SELECT last_seen FROM kb_relationships WHERE type='sighting' AND source_ref=?", (oid,)):
        times.append(_dt(ls))
    times = [t for t in times if t]
    return max(1, min(100, best)), (max(times) if times else None)


def _value(obj: dict[str, Any]) -> str:
    if obj.get("type") == "file":
        h = obj.get("hashes") or {}
        return str(h.get("SHA-256") or h.get("SHA-1") or h.get("MD5") or next(iter(h.values()), ""))
    return str(obj.get("value") or obj.get("name") or "")


def refresh(now: datetime | None = None) -> dict[str, Any]:
    """Recalcula o estado de decaimento de todos os observáveis (e registra revalorizações)."""
    now = now or _now()
    with kb() as s:
        s.c.executescript(SCHEMA)
        cfg = settings(s)
        prev = {r[0]: (r[1], r[2], int(r[3])) for r in s.c.execute("SELECT observable_id, status, base_time, revived_count FROM ioc_decay")}
        rows = s.c.execute(f"SELECT id, type, confidence, last_seen, modified, data_json FROM kb_objects WHERE type IN "
                           f"({','.join('?' * len(TYPES))})", list(TYPES)).fetchall()
        counts = {"total": 0, "ativos": 0, "vencidos": 0, "sem_score": 0, "revalorizados": 0}
        seen = set()
        for r in rows:
            obj = json.loads(r["data_json"])
            value = _value(obj)
            original, base = _evidence(s, r["id"], value, r)
            if base is None:
                continue
            t = TYPES[r["type"]]
            st = compute(original, base, cfg["half_life_days"][t], cfg["expire_score"], now)
            status = "sem_score" if original < cfg["expire_score"] else "vencido" if st["expired"] else "ativo"
            old = prev.get(r["id"])
            revived = old[2] if old else 0
            last_rev = None
            if old and old[0] == "vencido" and status == "ativo" and _dt(old[1]) and base > _dt(old[1]):
                revived += 1
                last_rev = now.isoformat(timespec="seconds")
                counts["revalorizados"] += 1
            s.c.execute("INSERT INTO ioc_decay(observable_id,ioc_type,value,original_score,base_time,status,revived_count,last_revived_at,updated_at) "
                        "VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(observable_id) DO UPDATE SET ioc_type=excluded.ioc_type, value=excluded.value, "
                        "original_score=excluded.original_score, base_time=excluded.base_time, status=excluded.status, "
                        "revived_count=excluded.revived_count, last_revived_at=COALESCE(excluded.last_revived_at, ioc_decay.last_revived_at), "
                        "updated_at=excluded.updated_at",
                        (r["id"], t, value[:500], original, base.isoformat(timespec="seconds"), status, revived, last_rev,
                         now.isoformat(timespec="seconds")))
            seen.add(r["id"])
            counts["total"] += 1
            counts[{"ativo": "ativos", "vencido": "vencidos"}.get(status, "sem_score")] += 1
        for oid in set(prev) - seen:
            s.c.execute("DELETE FROM ioc_decay WHERE observable_id=?", (oid,))
        return counts


def _row(s, r, cfg, now) -> dict[str, Any]:
    hl = cfg["half_life_days"][r["ioc_type"]]
    st = compute(r["original_score"], _dt(r["base_time"]), hl, cfg["expire_score"], now)
    status = "sem_score" if r["original_score"] < cfg["expire_score"] else "vencido" if st["expired"] else "ativo"
    return {"id": r["observable_id"], "type": r["ioc_type"], "type_label": LABELS[r["ioc_type"]], "value": r["value"],
            "original_score": r["original_score"], **st, "status": status, "half_life_days": hl,
            "last_evidence": r["base_time"], "revived_count": r["revived_count"], "last_revived_at": r["last_revived_at"]}


def listing(status: str | None = None, ioc_type: str | None = None, limit: int = 500, recalc: bool = True) -> dict[str, Any]:
    if recalc:
        counts = refresh()
    now = _now()
    with kb() as s:
        s.c.executescript(SCHEMA)
        cfg = settings(s)
        sql, args = "SELECT * FROM ioc_decay", []
        if ioc_type:
            if ioc_type not in DEFAULT_HALF_LIFE:
                raise ValueError("Tipo de IOC desconhecido.")
            sql += " WHERE ioc_type=?"
            args.append(ioc_type)
        items = [_row(s, r, cfg, now) for r in s.c.execute(sql, args).fetchall()]
    if status in ("ativo", "vencido", "sem_score"):
        items = [i for i in items if i["status"] == status]
    elif status not in (None, "", "todos"):
        raise ValueError("Situação inválida (ativo, vencido, sem_score ou todos).")
    items.sort(key=lambda i: ({"ativo": 0, "vencido": 1}.get(i["status"], 2), -i["current_score"]))
    out = {"settings": cfg, "count": len(items), "items": items[:max(1, min(5000, int(limit)))]}
    if recalc:
        out["summary"] = counts
    return out


def state_of(s, oid: str) -> dict[str, Any] | None:
    s.c.executescript(SCHEMA)
    r = s.c.execute("SELECT * FROM ioc_decay WHERE observable_id=?", (oid,)).fetchone()
    if not r:
        return None
    cfg = settings(s)
    d = _row(s, r, cfg, _now())
    d["curve"] = curve(d["original_score"], d["half_life_days"], cfg["expire_score"], d["age_days"])
    d["expire_score"] = cfg["expire_score"]
    return d


def detail(oid: str) -> dict[str, Any]:
    refresh()
    with kb() as s:
        d = state_of(s, oid)
    if not d:
        raise LookupError("Observável sem estado de decaimento (sem evidência datada).")
    return d


def active_ids() -> set[str]:
    refresh()
    with kb() as s:
        return {r[0] for r in s.c.execute("SELECT observable_id FROM ioc_decay WHERE status='ativo'")}


def is_expired(s, oid: str) -> bool:
    try:
        r = s.c.execute("SELECT status FROM ioc_decay WHERE observable_id=?", (oid,)).fetchone()
    except Exception:  # noqa: BLE001
        return False
    return bool(r and r[0] == "vencido")


def feed(fmt: str = "json", ioc_type: str | None = None, min_score: float = 0) -> Any:
    """Feed de IOCs ATIVOS (vencidos excluídos) em JSON, CSV ou bundle STIX 2.1."""
    data = listing("ativo", ioc_type, limit=5000)
    items = [i for i in data["items"] if i["current_score"] >= min_score]
    if fmt == "json":
        return {"generated_at": _now().isoformat(timespec="seconds"), "count": len(items), "expired_excluded": True,
                "settings": data["settings"], "iocs": items}
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf, delimiter=";")
        w.writerow(["tipo", "valor", "score_original", "score_atual", "valido_ate", "ultima_evidencia", "meia_vida_dias", "id_stix"])
        for i in items:
            w.writerow([i["type"], i["value"], i["original_score"], i["current_score"], i["valid_until"], i["last_evidence"],
                        i["half_life_days"], i["id"]])
        return buf.getvalue()
    if fmt == "stix":
        from .graph import bundle
        b = bundle([i["id"] for i in items]) if items else {"type": "bundle", "id": f"bundle--{stix.stable_id('x', 'vazio')[-36:]}", "objects": []}
        by = {i["id"]: i for i in items}
        for o in b.get("objects", []):
            if o.get("id") in by:
                o["x_cti_current_score"] = by[o["id"]]["current_score"]
                o["x_cti_valid_until"] = by[o["id"]]["valid_until"]
        return b
    raise ValueError("Formato inválido (json, csv ou stix).")
