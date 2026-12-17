"""Modelo STIX 2.1 mínimo da base de conhecimento (v2.3.0).

* Identificadores determinísticos: SCOs usam UUIDv5 no namespace oficial do STIX 2.1
  (``00abedb4-aa42-466c-9c01-fed23315a9b7``) sobre o JSON canônico das propriedades que
  contribuem para o id (seção 2.9 da especificação). SDOs, SROs e relatórios usam UUIDv5 em um
  namespace próprio do CTI sobre uma chave estável (tipo + nome normalizado, ou origem + id),
  o que permite deduplicar importações repetidas. A especificação recomenda (SHOULD) UUIDv4 para
  SDOs; o UUIDv5 continua válido e é a escolha documentada em docs/KNOWLEDGE_GRAPH.md.
* Marcações TLP 2.0 com os ids canônicos publicados pela OASIS (cti-stix-common-objects).
* Validador estrutural próprio (a biblioteca ``stix2`` não é dependência do projeto).
"""
from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any

SPEC = "2.1"
SCO_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
CTI_NAMESPACE = uuid.UUID("5d0b8a1e-2f1c-5b55-9a3e-c71a0c0de230")

SDO_TYPES = {"malware", "threat-actor", "intrusion-set", "campaign", "attack-pattern", "tool", "vulnerability",
             "identity", "report", "note", "indicator"}
SCO_TYPES = {"ipv4-addr", "ipv6-addr", "domain-name", "url", "file", "email-addr", "software"}
SRO_TYPES = {"relationship", "sighting"}
REL_TYPES = {"uses", "indicates", "attributed-to", "targets", "related-to", "exploits", "variant-of", "based-on"}
HASH_ALGOS = ("MD5", "SHA-1", "SHA-256")

TLP_EXTENSION = "extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d"
TLP = {
    "TLP:CLEAR": "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
    "TLP:GREEN": "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
    "TLP:AMBER": "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
    "TLP:AMBER+STRICT": "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
    "TLP:RED": "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1",
}
TLP_BY_ID = {v: k for k, v in TLP.items()}
DEFAULT_TLP = "TLP:AMBER"

ID_RE = re.compile(r"^([a-z0-9][a-z0-9-]*[a-z0-9])--([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$")
TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$")
HEX = {"MD5": 32, "SHA-1": 40, "SHA-256": 64}


def now() -> str:
    """Carimbo de tempo STIX (UTC, milissegundos, sufixo Z)."""
    return ts(datetime.now(timezone.utc))


def ts(value: Any) -> str | None:
    """Converte datas variadas (ISO, 'AAAA-MM-DD HH:MM:SS', epoch) para o formato STIX."""
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        dt = datetime.fromtimestamp(float(value), timezone.utc)
    elif isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    else:
        text = str(value).strip().replace(" ", "T", 1)
        if TS_RE.match(text):
            return text if "." in text else text[:-1] + ".000Z"
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
            text += "T00:00:00"
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
        dt = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def canonical(data: Any) -> str:
    """JSON canônico (RFC 8785 para strings, inteiros e objetos simples)."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _choose_hash(hashes: dict[str, str]) -> dict[str, str]:
    for algo in HASH_ALGOS:
        if hashes.get(algo):
            return {algo: hashes[algo]}
    key = sorted(hashes)[0]
    return {key: hashes[key]}


def sco_id(sco_type: str, props: dict[str, Any]) -> str:
    """Id determinístico de SCO (UUIDv5 + propriedades de contribuição do STIX 2.1)."""
    if sco_type == "file":
        contrib: dict[str, Any] = {}
        if props.get("hashes"):
            contrib["hashes"] = _choose_hash(props["hashes"])
        if props.get("name"):
            contrib["name"] = props["name"]
        if not contrib:
            raise ValueError("file exige hashes ou name")
    elif sco_type == "software":
        if not props.get("name"):
            raise ValueError("software exige name")
        contrib = {k: props[k] for k in ("name", "cpe", "swid", "vendor", "version") if props.get(k)}
    elif sco_type in SCO_TYPES:
        if not props.get("value"):
            raise ValueError(f"{sco_type} exige value")
        contrib = {"value": props["value"]}
    else:
        raise ValueError(f"Tipo de SCO não suportado: {sco_type}")
    return f"{sco_type}--{uuid.uuid5(SCO_NAMESPACE, canonical(contrib))}"


def stable_id(obj_type: str, *key: Any) -> str:
    """Id determinístico para SDO/SRO/relatório a partir de uma chave estável."""
    return f"{obj_type}--{uuid.uuid5(CTI_NAMESPACE, obj_type + '|' + '|'.join(str(k).strip().lower() for k in key))}"


def name_key(name: str) -> str:
    return re.sub(r"\s+", " ", str(name or "")).strip().lower()


# ------------------------------------------------------------------------- observáveis a partir de IOCs do CTI
IOC_TO_SCO = {"ipv4": "ipv4-addr", "ipv6": "ipv6-addr", "domain": "domain-name", "url": "url",
              "md5": "file", "sha1": "file", "sha256": "file", "email": "email-addr"}
HASH_NAMES = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}


def sco_props(ioc_type: str, value: str, extra_hashes: dict[str, str] | None = None) -> tuple[str, dict[str, Any]]:
    sco_type = IOC_TO_SCO.get(ioc_type)
    if not sco_type:
        raise ValueError(f"IOC do tipo {ioc_type} não vira observável")
    if sco_type == "file":
        hashes = {HASH_NAMES[ioc_type]: value.lower()}
        for algo, h in (extra_hashes or {}).items():
            if algo in HEX and isinstance(h, str) and re.fullmatch(f"[0-9a-fA-F]{{{HEX[algo]}}}", h):
                hashes.setdefault(algo, h.lower())
        return sco_type, {"hashes": hashes}
    return sco_type, {"value": value}


def marking_definition(label: str) -> dict[str, Any]:
    return {"type": "marking-definition", "spec_version": SPEC, "id": TLP[label], "created": "2022-10-01T00:00:00.000Z",
            "name": label, "extensions": {TLP_EXTENSION: {"extension_type": "property-extension",
                                                          "tlp_2_0": label.split(":", 1)[1].lower()}}}


# ------------------------------------------------------------------------- validação estrutural
REQUIRED = {
    "malware": ("name", "is_family"), "threat-actor": ("name",), "intrusion-set": ("name",), "campaign": ("name",),
    "attack-pattern": ("name",), "tool": ("name",), "vulnerability": ("name",), "identity": ("name",),
    "report": ("name", "published", "object_refs"), "note": ("content", "object_refs"),
    "indicator": ("pattern", "pattern_type", "valid_from"),
    "relationship": ("relationship_type", "source_ref", "target_ref"), "sighting": ("sighting_of_ref",),
    "marking-definition": (),
}


def _ref_ok(value: Any) -> bool:
    return isinstance(value, str) and bool(ID_RE.match(value))


def validate_object(obj: Any) -> list[str]:
    """Erros estruturais de um objeto STIX 2.1 (lista vazia = válido)."""
    errs: list[str] = []
    if not isinstance(obj, dict):
        return ["objeto não é um dicionário"]
    t, oid = obj.get("type"), obj.get("id")
    where = oid or t or "?"
    m = ID_RE.match(oid or "") if isinstance(oid, str) else None
    if not m:
        errs.append(f"{where}: id inválido")
    elif m.group(1) != t:
        errs.append(f"{where}: prefixo do id difere do type")
    if obj.get("spec_version") != SPEC:
        errs.append(f"{where}: spec_version deve ser 2.1")
    known = SDO_TYPES | SCO_TYPES | SRO_TYPES | {"marking-definition"}
    if t not in known:
        errs.append(f"{where}: type não suportado ({t})")
        return errs
    if t not in SCO_TYPES:
        for f in ("created",) if t == "marking-definition" else ("created", "modified"):
            if not (isinstance(obj.get(f), str) and TS_RE.match(obj[f])):
                errs.append(f"{where}: {f} ausente ou fora do formato")
        if t != "marking-definition" and obj.get("created") and obj.get("modified") and obj["modified"] < obj["created"]:
            errs.append(f"{where}: modified anterior a created")
    for f in REQUIRED.get(t, ()):
        if obj.get(f) in (None, "", []):
            errs.append(f"{where}: propriedade obrigatória ausente: {f}")
    if "confidence" in obj and not (isinstance(obj["confidence"], int) and 0 <= obj["confidence"] <= 100):
        errs.append(f"{where}: confidence deve ser inteiro 0–100")
    for f in ("created_by_ref", "source_ref", "target_ref", "sighting_of_ref"):
        if f in obj and not _ref_ok(obj[f]):
            errs.append(f"{where}: {f} inválido")
    for f in ("object_marking_refs", "object_refs", "where_sighted_refs", "observed_data_refs"):
        if f in obj and (not isinstance(obj[f], list) or not all(_ref_ok(x) for x in obj[f])):
            errs.append(f"{where}: {f} inválido")
    if t in SCO_TYPES:
        if t == "file":
            hashes = obj.get("hashes") or {}
            if not hashes and not obj.get("name"):
                errs.append(f"{where}: file exige hashes ou name")
            for algo, h in hashes.items():
                if algo in HEX and not re.fullmatch(f"[0-9a-f]{{{HEX[algo]}}}", str(h)):
                    errs.append(f"{where}: hash {algo} inválido")
        elif t != "software" and not obj.get("value"):
            errs.append(f"{where}: value obrigatório")
        elif t == "software" and not obj.get("name"):
            errs.append(f"{where}: name obrigatório")
        else:
            try:
                if oid != sco_id(t, obj):
                    errs.append(f"{where}: id não corresponde ao UUIDv5 das propriedades de contribuição")
            except ValueError as exc:
                errs.append(f"{where}: {exc}")
    if t == "relationship" and obj.get("source_ref") == obj.get("target_ref"):
        errs.append(f"{where}: relação de um objeto com ele mesmo")
    if t == "sighting":
        ref = str(obj.get("sighting_of_ref", ""))
        if ref.split("--")[0] in SCO_TYPES | SRO_TYPES:
            errs.append(f"{where}: sighting_of_ref deve apontar para um SDO")
        if "count" in obj and not (isinstance(obj["count"], int) and 0 <= obj["count"] <= 999999999):
            errs.append(f"{where}: count inválido")
    for ref in obj.get("external_references") or []:
        if not isinstance(ref, dict) or not ref.get("source_name"):
            errs.append(f"{where}: external_references exige source_name")
    if t == "marking-definition" and obj.get("id") in TLP_BY_ID and obj.get("name") != TLP_BY_ID[obj["id"]]:
        errs.append(f"{where}: nome da marcação TLP não confere")
    return errs


def validate_bundle(bundle: Any) -> list[str]:
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        return ["bundle: type deve ser 'bundle'"]
    errs: list[str] = []
    if not (isinstance(bundle.get("id"), str) and ID_RE.match(bundle["id"]) and bundle["id"].startswith("bundle--")):
        errs.append("bundle: id inválido")
    if "spec_version" in bundle:
        errs.append("bundle: spec_version não existe no bundle STIX 2.1")
    objs = bundle.get("objects")
    if not isinstance(objs, list):
        return errs + ["bundle: objects deve ser lista"]
    ids = [o.get("id") for o in objs if isinstance(o, dict)]
    if len(ids) != len(set(ids)):
        errs.append("bundle: ids duplicados")
    for o in objs:
        errs.extend(validate_object(o))
    present = set(ids)
    for o in objs:
        if not isinstance(o, dict):
            continue
        refs = [o.get(k) for k in ("source_ref", "target_ref", "sighting_of_ref", "created_by_ref") if o.get(k)]
        refs += list(o.get("object_marking_refs") or []) + list(o.get("where_sighted_refs") or [])
        for r in refs:
            if r not in present:
                errs.append(f"{o.get('id')}: referência {r} ausente do bundle")
    return errs
