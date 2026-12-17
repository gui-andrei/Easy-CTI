"""Autopopulação da base de conhecimento a partir das evidências já coletadas (v2.3.0).

Regra central: **nenhuma ligação é inventada**. Cada relação nasce de um campo explícito de uma
fonte (família no MalwareBazaar/Hybrid Analysis/ThreatFox/URLhaus/Feodo, adversário/família/
técnica declarados em um pulse do OTX) ou do conjunto de dados do MITRE ATT&CK. Rótulos livres
(tags), vereditos de antivírus e heurísticas de nome NÃO geram relações nesta versão.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from . import stix
from .store import Store, kb

# Confiança padrão por fonte (0–100) quando a própria fonte não informa.
CONFIDENCE = {"malwarebazaar": 70, "hybrid_analysis": 60, "threatfox": 60, "urlhaus": 60, "feodo_tracker": 80, "otx": 40}
FAMILY_TYPES = ("malware", "tool", "intrusion-set")
ATTACK_ID = re.compile(r"^T\d{4}(\.\d{3})?$")
BAD_FAMILY = {"", "none", "null", "unknown", "n/a", "-", "generic", "malware", "trojan"}


def _clean_family(name: Any) -> str | None:
    if not isinstance(name, str):
        return None
    name = re.sub(r"\s+", " ", name).strip()[:120]
    return None if name.lower() in BAD_FAMILY else name


def _day(created_at: str | None) -> str:
    try:
        return datetime.fromisoformat(str(created_at).replace("Z", "+00:00")).strftime("%d/%m/%Y")
    except ValueError:
        return datetime.now(timezone.utc).strftime("%d/%m/%Y")


def _families(name: str, evidence: dict[str, Any]) -> list[tuple[str, int, dict[str, Any]]]:
    """(família, confiança, contexto) declarados explicitamente pela fonte ``name``."""
    item = evidence.get(name) or {}
    if item.get("status") != "ok":
        return []
    data = item.get("data")
    out: list[tuple[str, int, dict[str, Any]]] = []
    if name == "malwarebazaar" and isinstance(data, dict):
        for s in data.get("samples") or []:
            fam = _clean_family(s.get("signature"))
            if fam:
                out.append((fam, CONFIDENCE[name], {"first_seen": s.get("first_seen"), "last_seen": s.get("last_seen"),
                                                    "url": s.get("link"), "field": "signature"}))
    elif name == "hybrid_analysis":
        rows = data if isinstance(data, list) else (data.get("reports") or data.get("result") or [data]) if isinstance(data, dict) else []
        for r in rows:
            if isinstance(r, dict):
                fam = _clean_family(r.get("vx_family"))
                if fam:
                    out.append((fam, CONFIDENCE[name], {"first_seen": r.get("analysis_start_time"), "field": "vx_family"}))
    elif name == "threatfox" and isinstance(data, dict):
        for r in data.get("iocs") or []:
            fam = _clean_family(r.get("malware"))
            if fam:
                conf = r.get("confidence")
                conf = int(conf) if isinstance(conf, (int, float)) and 0 <= conf <= 100 else CONFIDENCE[name]
                out.append((fam, conf, {"first_seen": r.get("first_seen"), "last_seen": r.get("last_seen"), "url": r.get("link"),
                                        "field": "malware_printable"}))
    elif name == "urlhaus" and isinstance(data, dict) and data.get("found"):
        fam = _clean_family(data.get("signature"))
        if fam:
            out.append((fam, CONFIDENCE[name], {"first_seen": data.get("first_seen"), "url": data.get("link"), "field": "signature"}))
    elif name == "feodo_tracker" and isinstance(data, dict) and data.get("found"):
        fam = _clean_family(data.get("malware"))
        if fam:
            out.append((fam, CONFIDENCE[name], {"first_seen": data.get("first_seen"), "last_seen": data.get("last_online"),
                                                "field": "malware"}))
    seen, uniq = set(), []
    for fam, conf, ctx in out:
        if fam.lower() not in seen:
            seen.add(fam.lower())
            uniq.append((fam, conf, ctx))
    return uniq


def _otx_pulses(evidence: dict[str, Any]) -> list[dict[str, Any]]:
    item = evidence.get("otx") or {}
    data = item.get("data") if item.get("status") == "ok" else None
    pulses = ((data or {}).get("pulse_info") or {}).get("pulses") if isinstance(data, dict) else None
    return [p for p in (pulses or [])[:30] if isinstance(p, dict)]


def from_investigation(store: Store, inv_id: int, created_at: str | None, ioc_type: str, ioc_value: str,
                       evidence: dict[str, Any], verdict: str | None = None, score: int | None = None) -> dict[str, Any]:
    """Cria observável, relatório da investigação e relações explícitas. Idempotente."""
    when = stix.ts(created_at) or stix.now()
    day = _day(created_at)
    cti = store.source_identity("cti")
    summary = {"observable_id": None, "reports": [], "relationships": [], "objects": []}
    inv_report = store.report(("investigacao", inv_id), f"Investigação #{inv_id} de {day} — {ioc_value}"[:300], "cti", when,
                              confidence=50, description=f"Investigação local do CTI. Veredito: {verdict or '—'} ({score if score is not None else '—'}/100).",
                              labels=["indicator"], origin="investigacao")
    summary["reports"].append(inv_report)
    if ioc_type == "cve":
        vid = store.named("vulnerability", ioc_value.upper(), "investigacao", cti, 80,
                          extra={"external_references": [{"source_name": "cve", "external_id": ioc_value.upper()}]})
        store.link(inv_report, vid, 80, "CVE investigada")
        summary["observable_id"] = vid
        return summary
    extra_hashes: dict[str, str] = {}
    mb = (evidence.get("malwarebazaar") or {}).get("data") or {}
    for s in (mb.get("samples") or []) if isinstance(mb, dict) else []:
        hashes = {"MD5": s.get("md5_hash"), "SHA-1": s.get("sha1_hash"), "SHA-256": s.get("sha256_hash")}
        if ioc_value.lower() in {str(h).lower() for h in hashes.values() if h}:  # só hashes da MESMA amostra
            extra_hashes = hashes
            break
    obs = store.observable(ioc_type, ioc_value, {k: v for k, v in extra_hashes.items() if v}, first_seen=when, last_seen=when,
                           origin="investigacao")
    summary["observable_id"] = obs
    store.link(inv_report, obs, 50, f"IOC investigado ({ioc_type})")

    for name in ("malwarebazaar", "hybrid_analysis", "threatfox", "urlhaus", "feodo_tracker"):
        fams = _families(name, evidence)
        if not fams:
            continue
        ident = store.source_identity(name)
        rep = store.report(("investigacao", inv_id, name), f"{store.get_raw(ident)['name']} — {ioc_value} ({day})"[:300], name, when,
                           confidence=max(c for _, c, _ in fams),
                           external_references=[{"source_name": name, "url": c["url"]} for _, _, c in fams
                                                if str(c.get("url") or "").startswith("https://")][:5] or None,
                           origin="investigacao")
        summary["reports"].append(rep)
        store.link(rep, obs, max(c for _, c, _ in fams), f"IOC presente em {name}")
        for fam, conf, ctx in fams:
            mid = store.named("malware", fam, "investigacao", ident, conf, lookup_types=FAMILY_TYPES)
            store.link(rep, mid, conf, f"{name}: {ctx['field']} = {fam}")
            rid = store.relate(obs, "indicates", mid, rep, conf, f"{name}: campo {ctx['field']} = {fam}", "investigacao", ident,
                               first_seen=ctx.get("first_seen"), last_seen=ctx.get("last_seen"))
            summary["relationships"].append(rid)
            summary["objects"].append(mid)

    _shodan(store, inv_id, when, day, ioc_value, obs, evidence, summary)

    pulses = _otx_pulses(evidence)
    if pulses:
        ident = store.source_identity("otx")
        for p in pulses:
            pid = str(p.get("id") or "")[:64]
            explicit = bool(p.get("adversary") or p.get("malware_families") or p.get("attack_ids"))
            if not (pid and explicit):
                continue
            url = f"https://otx.alienvault.com/pulse/{pid}" if re.fullmatch(r"[0-9a-f]{24}", pid) else None
            rep = store.report(("otx", pid), f"OTX: {str(p.get('name') or pid)[:200]}", "otx", p.get("created") or when,
                               confidence=CONFIDENCE["otx"], description=str(p.get("description") or "")[:1500],
                               external_references=[{"source_name": "otx", "url": url}] if url else None, origin="investigacao")
            summary["reports"].append(rep)
            store.link(rep, obs, CONFIDENCE["otx"], "IOC listado no pulse")
            adv = _clean_family(p.get("adversary"))
            if adv:
                aid = store.named("intrusion-set", adv, "investigacao", ident, CONFIDENCE["otx"], lookup_types=("intrusion-set", "threat-actor"))
                store.link(rep, aid, CONFIDENCE["otx"], f"OTX: adversary = {adv}")
                summary["relationships"].append(store.relate(obs, "indicates", aid, rep, CONFIDENCE["otx"], f"OTX pulse {pid}: adversary = {adv}",
                                                             "investigacao", ident, first_seen=p.get("created"), last_seen=p.get("modified")))
            for fam_obj in p.get("malware_families") or []:
                fam = _clean_family(fam_obj.get("display_name") if isinstance(fam_obj, dict) else fam_obj)
                if fam:
                    mid = store.named("malware", fam, "investigacao", ident, CONFIDENCE["otx"], lookup_types=FAMILY_TYPES)
                    store.link(rep, mid, CONFIDENCE["otx"], f"OTX: malware_families = {fam}")
                    summary["relationships"].append(store.relate(obs, "indicates", mid, rep, CONFIDENCE["otx"],
                                                                 f"OTX pulse {pid}: malware_families = {fam}", "investigacao", ident))
            for att in p.get("attack_ids") or []:
                tid = str(att.get("id") if isinstance(att, dict) else att or "").upper()
                if not ATTACK_ID.match(tid):
                    continue
                ap = store.find_alias(f"extid:{tid.lower()}")
                if not ap:
                    ap = store.upsert_object({"type": "attack-pattern", "id": stix.stable_id("attack-pattern", tid),
                                              "name": str(att.get("name") or tid)[:200] if isinstance(att, dict) else tid,
                                              "created_by_ref": ident,
                                              "external_references": [{"source_name": "mitre-attack", "external_id": tid}]},
                                             origin="investigacao", confidence=CONFIDENCE["otx"])
                store.link(rep, ap, CONFIDENCE["otx"], f"OTX: attack_ids = {tid}")
                summary["relationships"].append(store.relate(obs, "indicates", ap, rep, CONFIDENCE["otx"],
                                                             f"OTX pulse {pid}: attack_ids = {tid} (evidência direta)", "investigacao", ident))
    return summary


def _shodan(store: Store, inv_id: int, when: str, day: str, ioc_value: str, obs: str, evidence: dict[str, Any],
            summary: dict[str, Any]) -> None:
    """Shodan API: software e CVEs INDEXADAS (baixa confiança; nunca confirmadas — validar no ativo)."""
    item = evidence.get("shodan_api") or {}
    data = item.get("data") if item.get("status") == "ok" else None
    if not isinstance(data, dict) or not (data.get("services") or data.get("vulns")):
        return
    ident = store.source_identity("shodan")
    rep = store.report(("investigacao", inv_id, "shodan"), f"Shodan {day} — {ioc_value}"[:300], "shodan", when, confidence=40,
                       labels=["observed-data"], origin="investigacao",
                       external_references=[{"source_name": "shodan", "url": f"https://www.shodan.io/host/{ioc_value}"}])
    summary["reports"].append(rep)
    store.link(rep, obs, 40, "IP indexado pelo Shodan (API)")
    for svc in (data.get("services") or [])[:60]:
        if not svc.get("product"):
            continue
        props = {"name": str(svc["product"])[:120], **({"version": str(svc["version"])[:60]} if svc.get("version") else {})}
        if svc.get("cpe"):
            props["cpe"] = str(svc["cpe"][0])[:200]
        sw = store.upsert_object({"type": "software", "id": stix.sco_id("software", {k: props[k] for k in ("name", "version") if k in props}), **props},
                                 origin="investigacao")
        store.link(rep, sw, 40, f"Shodan: porta {svc.get('port')}/{svc.get('transport') or 'tcp'}")
        summary["relationships"].append(store.relate(obs, "related-to", sw, rep, 40, f"Shodan: {props['name']} {props.get('version') or ''} "
                                                     f"na porta {svc.get('port')} (indexado — validar no ativo)", "investigacao", ident))
    for cve in (data.get("vulns") or [])[:100]:
        vid = store.named("vulnerability", cve, "investigacao", ident, 30,
                          extra={"external_references": [{"source_name": "cve", "external_id": cve}]})
        store.link(rep, vid, 30, "CVE indexada pelo Shodan — validar no ativo")
        summary["relationships"].append(store.relate(obs, "related-to", vid, rep, 30, f"{cve} indexada pelo Shodan — validar no ativo "
                                                     "(não confirmada)", "investigacao", ident))


def populate_investigation(result: dict[str, Any], path=None) -> dict[str, Any] | None:
    """Gancho chamado por ``investigate`` após salvar a investigação."""
    if not result.get("investigation_id"):
        return None
    ind = result["indicator"]
    with kb(path) as store:
        return from_investigation(store, result["investigation_id"], stix.now(), ind["type"], ind["value"], result.get("evidence") or {},
                                  (result.get("risk") or {}).get("verdict"), (result.get("risk") or {}).get("score"))


def record_sightings(matches: list[dict[str, Any]], events: list[dict[str, Any]] | None = None, path=None) -> dict[str, Any]:
    """IOC avistado no ambiente (correlação com eventos CrowdStrike/Wazuh) → sighting STIX."""
    if not matches:
        return {"sightings": 0, "report_id": None}
    when = stix.now()
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for m in matches:
        ind = m.get("indicator") or {}
        if ind.get("type") in stix.IOC_TO_SCO:
            src = re.sub(r"[^\w .-]", "", str(m.get("source") or "desconhecida"))[:40] or "desconhecida"
            groups.setdefault((ind["type"], ind["value"], src), []).append(m)
    out = []
    with kb(path) as store:
        rep = store.report(("correlacao", when[:16]), f"Correlação de eventos de {_day(when)} {when[11:16]} UTC", "correlacao", when,
                           confidence=80, labels=["observed-data"], origin="correlacao")
        for (t, value, src), ms in groups.items():
            obs = store.observable(t, value, first_seen=when, last_seen=when, origin="correlacao")
            where = store.upsert_object({"type": "identity", "id": stix.stable_id("identity", "ambiente", src),
                                         "name": f"Ambiente monitorado — {src}", "identity_class": "system",
                                         "created_by_ref": store.source_identity("cti")}, origin="correlacao", confidence=100)
            store.link(rep, obs, 80, f"{len(ms)} ocorrência(s) em eventos de {src}")
            store.link(rep, where, 100, "fonte dos eventos")
            fields = sorted({str(m.get("field"))[:80] for m in ms})[:5]
            out.append(store.sighting(obs, where, rep, len(ms), when, when, f"Campos: {', '.join(fields)}"))
    return {"sightings": len(out), "report_id": rep, "ids": out}
