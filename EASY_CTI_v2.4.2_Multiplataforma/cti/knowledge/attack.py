"""Importação do MITRE ATT&CK Enterprise (bundle STIX oficial) como dados de referência (v2.3.0).

Importa intrusion-sets, malware, tools, campaigns e attack-patterns (sem revogados/obsoletos) e as
relações ``uses`` / ``attributed-to`` entre eles. Tudo entra com a identidade da MITRE como
``created_by_ref``, TLP:CLEAR e um relatório "MITRE ATT&CK Enterprise vX" como proveniência.
O download usa somente o endereço oficial fixo (HTTPS) e fica em cache em ``data/cache``.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import requests

from .. import __version__
from ..config import settings
from . import stix
from .store import MITRE_IDENTITY, Store, kb

ATTACK_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
CACHE_TTL = 7 * 86400
MAX_BYTES = 120 * 1024 * 1024
KEEP_TYPES = {"intrusion-set", "malware", "tool", "attack-pattern", "campaign"}
KEEP_FIELDS = ("name", "description", "aliases", "x_mitre_aliases", "kill_chain_phases", "external_references", "is_family",
               "x_mitre_platforms", "x_mitre_is_subtechnique", "first_seen", "last_seen", "malware_types", "tool_types",
               "created", "modified")
# Ordem das táticas da matriz Enterprise (usada se o bundle importado não trouxer x-mitre-matrix).
TACTICS = [("reconnaissance", "Reconnaissance", "TA0043"), ("resource-development", "Resource Development", "TA0042"),
           ("initial-access", "Initial Access", "TA0001"), ("execution", "Execution", "TA0002"),
           ("persistence", "Persistence", "TA0003"), ("privilege-escalation", "Privilege Escalation", "TA0004"),
           ("defense-evasion", "Defense Evasion", "TA0005"), ("credential-access", "Credential Access", "TA0006"),
           ("discovery", "Discovery", "TA0007"), ("lateral-movement", "Lateral Movement", "TA0008"),
           ("collection", "Collection", "TA0009"), ("command-and-control", "Command and Control", "TA0011"),
           ("exfiltration", "Exfiltration", "TA0010"), ("impact", "Impact", "TA0040")]


def cache_path() -> Path:
    return Path(settings().db_path).parent / "cache" / "enterprise-attack.json"


def fetch_bundle(force: bool = False, session: requests.Session | None = None) -> dict[str, Any]:
    """Bundle do ATT&CK: usa o cache local (7 dias) ou baixa do endereço oficial fixo."""
    path = cache_path()
    if path.is_file() and not force and time.time() - path.stat().st_mtime < CACHE_TTL:
        return json.loads(path.read_text(encoding="utf-8"))
    cfg = settings()
    if not cfg.external_lookups:
        if path.is_file():
            return json.loads(path.read_text(encoding="utf-8"))
        raise PermissionError("Consultas externas desativadas e nenhum cache do ATT&CK em data/cache.")
    resp = (session or requests.Session()).get(ATTACK_URL, timeout=max(60, cfg.request_timeout), stream=True,
                                               headers={"User-Agent": f"CTI/{__version__}"}, allow_redirects=False)
    resp.raise_for_status()
    size, chunks = 0, []
    for chunk in resp.iter_content(1 << 20):
        size += len(chunk)
        if size > MAX_BYTES:
            raise ValueError("Bundle do ATT&CK excede o limite de 120 MB")
        chunks.append(chunk)
    data = json.loads(b"".join(chunks).decode("utf-8"))
    if not isinstance(data, dict) or data.get("type") != "bundle":
        raise ValueError("Resposta do ATT&CK não é um bundle STIX")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    return data


def _ext_id(obj: dict[str, Any]) -> str | None:
    return next((r.get("external_id") for r in obj.get("external_references") or []
                 if r.get("source_name") == "mitre-attack" and r.get("external_id")), None)


def import_bundle(bundle: dict[str, Any], path=None) -> dict[str, Any]:
    """Importa (ou atualiza) o ATT&CK na base. Idempotente: ids originais da MITRE são preservados."""
    objs = [o for o in (bundle.get("objects") or []) if isinstance(o, dict)]
    version = next((o.get("x_mitre_version") for o in objs if o.get("type") == "x-mitre-collection"), None) or \
        next((o.get("x_mitre_attack_spec_version") for o in objs if o.get("type") == "x-mitre-matrix"), None) or "?"
    tactic_objs = {o.get("id"): o for o in objs if o.get("type") == "x-mitre-tactic"}
    matrix = next((o for o in objs if o.get("type") == "x-mitre-matrix" and not o.get("revoked")), None)
    tactics = []
    if matrix:
        for ref in matrix.get("tactic_refs") or []:
            t = tactic_objs.get(ref)
            if t and t.get("x_mitre_shortname"):
                tactics.append({"shortname": t["x_mitre_shortname"], "name": t.get("name"), "id": _ext_id(t)})
    if not tactics:
        tactics = [{"shortname": s, "name": n, "id": i} for s, n, i in TACTICS]
    counts: dict[str, int] = {}
    kept: set[str] = set()
    with kb(path) as store:
        store.source_identity("mitre")
        rep = store.report(("mitre-attack", "enterprise"), f"MITRE ATT&CK Enterprise (versão {version})", "mitre",
                           stix.now(), confidence=85, labels=["attack-pattern", "threat-actor"], tlp="TLP:CLEAR", origin="mitre",
                           description="Dados de referência do MITRE ATT&CK importados do bundle STIX oficial.",
                           external_references=[{"source_name": "mitre-attack", "url": "https://attack.mitre.org/"}])
        for o in objs:
            if o.get("type") not in KEEP_TYPES or o.get("revoked") or o.get("x_mitre_deprecated"):
                continue
            clean = {k: o[k] for k in KEEP_FIELDS if k in o}
            if "description" in clean:
                clean["description"] = str(clean["description"])[:2000]
            clean["external_references"] = [r for r in clean.get("external_references") or []
                                            if r.get("source_name") == "mitre-attack"][:3]
            clean.update({"type": o["type"], "id": o["id"], "created_by_ref": MITRE_IDENTITY})
            if clean["type"] == "malware":
                clean.setdefault("is_family", True)
            store.upsert_object(clean, origin="mitre", confidence=85, tlp="TLP:CLEAR")
            store.link(rep, o["id"], 85, f"ATT&CK {_ext_id(o) or o['type']}")
            kept.add(o["id"])
            counts[o["type"]] = counts.get(o["type"], 0) + 1
        rels = 0
        for o in objs:
            if o.get("type") != "relationship" or o.get("revoked") or o.get("x_mitre_deprecated"):
                continue
            if o.get("relationship_type") not in ("uses", "attributed-to"):
                continue
            if o.get("source_ref") not in kept or o.get("target_ref") not in kept:
                continue
            store.relate(o["source_ref"], o["relationship_type"], o["target_ref"], rep, 85,
                         f"MITRE ATT&CK: {o['relationship_type']}", "mitre", MITRE_IDENTITY, tlp="TLP:CLEAR", rid=o["id"],
                         extra={"description": str(o.get("description") or "")[:600]} if o.get("description") else None)
            rels += 1
        store.set_meta("attack_tactics", tactics)
        store.set_meta("attack_import", {"version": version, "at": stix.now(), "objects": counts, "relationships": rels})
    return {"version": version, "objects": counts, "relationships": rels, "tactics": len(tactics), "report_id": rep}


def tactics(store: Store) -> list[dict[str, Any]]:
    return store.meta("attack_tactics") or [{"shortname": s, "name": n, "id": i} for s, n, i in TACTICS]
