"""vulnx (ProjectDiscovery, MIT) — inteligência por CVE para a fila "Corrigir primeiro" (v2.4.0, etapa 4).

O antigo **cvemap foi renomeado para vulnx** (v2.0.0 do projeto) e a API antiga do cvemap foi descontinuada em
01/08/2025 — o CTI integra somente o vulnx. Por CVE: CISA KEV (e uso por ransomware, quando informado), EPSS, CVSS,
**template nuclei disponível** e **PoC/exploit público** (somente metadados: fonte e link — nunca código).

* Chave opcional da ProjectDiscovery Cloud (``PDCP_API_KEY``, cofre) — reduz limites de taxa; vai só no ambiente do
  processo, nunca na linha de comando.
* Consulta externa: respeita ``CTI_EXTERNAL_LOOKUPS``; cache local de 24 h; no máximo ``CTI_VULNX_MAX_CVES`` CVEs por
  enriquecimento (padrão 50).
* O vulnx **complementa** as fontes oficiais: KEV/EPSS do CISA/FIRST continuam valendo; o que vier só do vulnx é
  rotulado como tal. Opções e campos conferidos na documentação pública — **validar com a versão instalada**.
"""
from __future__ import annotations

import json
import os
import re
import time
from typing import Any

from . import intstate, pdtools
from .config import settings
from .db import connection

SECRET = "PDCP_API_KEY"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
SCHEMA = "CREATE TABLE IF NOT EXISTS vulnx_cache (cve TEXT PRIMARY KEY, at REAL NOT NULL, data_json TEXT NOT NULL);"
TTL = 24 * 3600
DEFAULTS = {"enrich_queue": True}
VALIDATE_NOTE = ("Subcomandos (vulnx id --json) e campos (is_kev, epss_score, cvss_score, is_poc, is_template…) conferidos na "
                 "documentação pública do vulnx — validar com a versão instalada.")


def _db(fn):
    with connection() as c:
        c.executescript(SCHEMA)
        return fn(c)


def max_cves() -> int:
    try:
        return max(1, min(100, int(os.getenv("CTI_VULNX_MAX_CVES", "50"))))
    except ValueError:
        return 50


def get_settings() -> dict[str, Any]:
    return intstate.get("vulnx", DEFAULTS)


def save_settings(values: dict[str, Any], actor: str | None = None) -> dict[str, Any]:
    from . import spiderfoot as sf
    clean = {"enrich_queue": bool(values["enrich_queue"])} if "enrich_queue" in values else {}
    intstate.put("vulnx", clean)
    sf.audit("vulnx: configuração", None, "ok", json.dumps(clean, ensure_ascii=False), actor)
    return get_settings()


def cmd_vulnx(cves: list[str]) -> list[str]:
    return ["--json", "--silent", "--disable-update-check", "id", ",".join(cves)]


def _bool(v: Any) -> bool:
    return v is True or str(v).strip().lower() in ("true", "1", "yes", "sim")


def _num(v: Any) -> float | None:
    try:
        return round(float(v), 4) if v not in (None, "") else None
    except (TypeError, ValueError):
        return None


def normalize(r: dict[str, Any]) -> dict[str, Any] | None:
    cve = str(r.get("cve_id") or r.get("doc_id") or r.get("id") or "").upper().strip()
    if not CVE_RE.fullmatch(cve):
        return None
    kev_list = r.get("kev") if isinstance(r.get("kev"), list) else []
    pocs = r.get("pocs") if isinstance(r.get("pocs"), list) else []
    ransom = _bool(r.get("is_ransomware")) or any(str((k or {}).get("known_ransomware_campaign_use", "")).lower() == "known"
                                                  for k in kev_list if isinstance(k, dict))
    poc_meta = []
    for p in pocs[:5]:
        if isinstance(p, dict):
            url = str(p.get("url") or "")[:300]
            poc_meta.append({"source": str(p.get("source") or "")[:60] or None, "url": url if url.startswith("https://") else None,
                             "added_at": str(p.get("added_at") or "")[:30] or None})
    tpl = r.get("templates") if isinstance(r.get("templates"), list) else []
    return {"cve": cve, "title": str(r.get("name") or r.get("title") or "")[:200] or None,
            "severity": str(r.get("severity") or "").lower() or None, "cvss": _num(r.get("cvss_score")),
            "epss": _num(r.get("epss_score")), "epss_percentile": _num(r.get("epss_percentile")),
            "kev": _bool(r.get("is_kev")) or bool(kev_list), "vkev": _bool(r.get("is_vkev")), "ransomware": ransom,
            "poc": _bool(r.get("is_poc")) or bool(pocs), "poc_count": len(pocs), "pocs": poc_meta,
            "template": _bool(r.get("is_template")) or bool(tpl) or bool(r.get("template_uri")),
            "template_uri": str(r.get("template_uri") or "")[:200] or None,
            "remote": _bool(r.get("is_remote")) if r.get("is_remote") is not None else None,
            "patch": _bool(r.get("is_patch_available")) if r.get("is_patch_available") is not None else None,
            "age_in_days": int(r["age_in_days"]) if str(r.get("age_in_days") or "").isdigit() else None,
            "source": "vulnx", "validate": "validar com a versão instalada"}


def parse_vulnx(text: str) -> dict[str, Any]:
    """Objeto (1 CVE), lista (várias), ``{"results"|"data": [...]}`` ou JSONL — tolerante a linhas inválidas."""
    text = (text or "").strip()
    raw: list[Any] = []
    bad = 0
    try:
        doc = json.loads(text) if text else []
        if isinstance(doc, dict):
            inner = doc.get("results") or doc.get("data")
            raw = inner if isinstance(inner, list) else [doc]
        elif isinstance(doc, list):
            raw = doc
    except ValueError:
        raw, bad = pdtools._lines(text)
    out = {}
    for r in raw:
        n = normalize(r) if isinstance(r, dict) else None
        if n:
            out[n["cve"]] = n
        else:
            bad += 1
    return {"results": out, "invalid": bad}


def _cache_get(cves: list[str]) -> dict[str, dict[str, Any]]:
    if not cves:
        return {}
    q = ",".join("?" * len(cves))
    rows = _db(lambda c: c.execute(f"SELECT cve, at, data_json FROM vulnx_cache WHERE cve IN ({q})", cves).fetchall())
    return {r["cve"]: json.loads(r["data_json"]) for r in rows if time.time() - r["at"] < TTL}


def _cache_put(items: dict[str, dict[str, Any]]) -> None:
    _db(lambda c: [c.execute("INSERT OR REPLACE INTO vulnx_cache(cve,at,data_json) VALUES (?,?,?)", (k, time.time(), json.dumps(v, ensure_ascii=False)))
                   for k, v in items.items()])


def available() -> bool:
    return bool(pdtools.config("vulnx")["enabled"] and pdtools.binary("vulnx"))


def lookup(cves: list[str], use_cache: bool = True) -> dict[str, Any]:
    clean = sorted({str(c).upper().strip() for c in cves if CVE_RE.fullmatch(str(c).upper().strip())})[:100]
    if not clean:
        raise ValueError("Informe CVEs no formato CVE-AAAA-NNNN.")
    cached = _cache_get(clean) if use_cache else {}
    todo = [c for c in clean if c not in cached]
    fetched: dict[str, dict[str, Any]] = {}
    notes = []
    if todo:
        if not settings().external_lookups:
            raise PermissionError("Consultas externas desativadas (CTI_EXTERNAL_LOOKUPS=false): o vulnx consulta a API da ProjectDiscovery.")
        from .vault import get_runtime_secret, is_unlocked
        key = get_runtime_secret(SECRET) if is_unlocked() else ""
        if not key:
            notes.append("sem PDCP_API_KEY no cofre: limites de taxa menores (a chave é gratuita e opcional para o vulnx)")
        code, out, err = pdtools.run("vulnx", cmd_vulnx(todo), 120, extra_env={"PDCP_API_KEY": key})
        parsed = parse_vulnx(out)
        fetched = parsed["results"]
        if code != 0 and not fetched:
            from .egress import redact
            raise pdtools.ToolError(f"vulnx terminou com código {code}: {redact(err.strip()[-300:], key) or 'sem detalhes'}")
        _cache_put(fetched)
        missing = [c for c in todo if c not in fetched]
        if missing:
            notes.append("não encontrados pelo vulnx: " + ", ".join(missing[:10]))
    res = {**cached, **fetched}
    return {"results": res, "cached": sorted(cached), "fetched": sorted(fetched), "notes": notes, "note": VALIDATE_NOTE}


def explain(v: dict[str, Any]) -> str:
    def yn(b):
        return "sim" if b else "não"
    parts = [f"KEV {yn(v.get('kev'))}" + (" (uso por ransomware)" if v.get("ransomware") else ""),
             f"EPSS {v['epss']:.2f}".replace(".", ",") if v.get("epss") is not None else "EPSS —",
             f"CVSS {v['cvss']:.1f}".replace(".", ",") if v.get("cvss") is not None else "CVSS —",
             f"PoC pública {yn(v.get('poc'))}", f"template nuclei {yn(v.get('template'))}"]
    return "vulnx: " + " · ".join(parts) + " — validar com a versão instalada"


def enrich_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Chamado por ``active_findings.enrich``: adiciona ``vulnx``/``nuclei_template``/explicação a cada achado com CVE.
    Silencioso se o vulnx faltar, estiver desligado ou sem consultas externas."""
    if not get_settings().get("enrich_queue", True) or not available() or not settings().external_lookups:
        return {"skipped": True}
    order = sorted((f for f in findings if f.get("cve")), key=lambda f: (not f.get("kev"), -(f.get("epss") or 0), -(f.get("cvss") or 0)))
    cves = list(dict.fromkeys(f["cve"].upper() for f in order))[:max_cves()]
    if not cves:
        return {"skipped": True}
    try:
        res = lookup(cves)["results"]
    except (pdtools.ToolMissing, pdtools.ToolError, PermissionError, ValueError) as exc:
        for f in findings:
            if f.get("cve"):
                f["vulnx_note"] = str(exc)[:160]
        return {"error": str(exc)[:200]}
    for f in findings:
        v = res.get((f.get("cve") or "").upper())
        if not v:
            continue
        f["vulnx"] = {k: v.get(k) for k in ("kev", "vkev", "ransomware", "epss", "cvss", "poc", "poc_count", "template", "remote", "patch")}
        f["nuclei_template"] = bool(v.get("template"))
        f["vulnx_explain"] = explain(v)
        if f.get("epss") is None and v.get("epss") is not None:
            f["epss"], f["epss_source"] = v["epss"], "vulnx"
        if not f.get("cvss") and v.get("cvss"):
            f["cvss"] = v["cvss"]
        if v.get("poc") and not f.get("exploit_public"):
            f["exploit_public"] = True
            f["exploit_sources"] = sorted({*(f.get("exploit_sources") or []), "vulnx (PoC pública)"})
    return {"enriched": sum(1 for f in findings if f.get("vulnx"))}


def status() -> dict[str, Any]:
    from .vault import get_runtime_secret, is_unlocked
    unlocked = is_unlocked()
    n = _db(lambda c: c.execute("SELECT COUNT(*) FROM vulnx_cache").fetchone()[0])
    return {"tool": pdtools.status()["vulnx"], "settings": get_settings(), "key_configured": bool(get_runtime_secret(SECRET)) if unlocked else None,
            "vault_unlocked": unlocked, "secret": SECRET, "cache_entries": n, "max_cves": max_cves(), "external_lookups": settings().external_lookups,
            "note": VALIDATE_NOTE, "rename_note": "O cvemap foi renomeado para vulnx; a API antiga do cvemap foi descontinuada em 01/08/2025."}
