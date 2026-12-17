"""Gerador de regras YARA a partir de IOCs investigados e do grafo de conhecimento (v2.3.0).

* Hash (MD5/SHA-1/SHA-256) → ``import "hash"`` + ``hash.<algo>(0, filesize) == "<hash>"`` (com ``filesize == N`` quando o
  tamanho é conhecido pelo MalwareBazaar/Hybrid Analysis).
* Domínio / URL / IP / e-mail → strings literais (valor *refanged*), condição ``any of them``; URL também gera host e caminho.
* Família de malware / grupo de ransomware → uma regra combinando os observáveis ligados no grafo; regras YARA de terceiros
  (ransomware.live PRO ``/yara/{grupo}``) aparecem como referência, com atribuição, sem modificação.
* Nomes de regras do MalwareBazaar que casaram com a amostra aparecem só como referência (nunca inventamos conteúdo).
* Validação: yara-python → binário ``yarac``/``yara`` (subprocesso sem shell, arquivo temporário) → verificador básico próprio.
  Nenhuma regra é executada contra arquivos do usuário.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from . import __version__
from .config import settings
from .normalization import normalize, refang

HEADER = ("// Regra gerada automaticamente — revisar e testar antes de usar em produção; regras por hash/strings de rede "
          "detectam apenas o artefato exato/strings literais.")
MIN_STR = 6
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}$")
# domínios comuns demais para virar assinatura (falsos positivos garantidos)
GENERIC_DOMAINS = {
    "google.com", "googleapis.com", "gstatic.com", "youtube.com", "microsoft.com", "windows.com", "windowsupdate.com",
    "live.com", "office.com", "office365.com", "outlook.com", "bing.com", "azure.com", "azureedge.net", "apple.com",
    "icloud.com", "amazon.com", "amazonaws.com", "cloudfront.net", "cloudflare.com", "akamai.net", "akamaihd.net",
    "facebook.com", "fbcdn.net", "instagram.com", "whatsapp.com", "twitter.com", "x.com", "linkedin.com", "github.com",
    "githubusercontent.com", "gitlab.com", "dropbox.com", "mozilla.org", "wikipedia.org", "yahoo.com", "gmail.com",
    "hotmail.com", "example.com", "example.org", "example.net", "localhost", "digicert.com", "letsencrypt.org",
}
NON_PUBLIC = [ipaddress.ip_network(n) for n in ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
                                                "172.16.0.0/12", "192.168.0.0/16", "240.0.0.0/4", "::1/128", "fc00::/7", "fe80::/10")]
GENERIC_EMAIL_DOMAINS = {"gmail.com", "hotmail.com", "outlook.com", "yahoo.com", "live.com", "icloud.com"}
HASH_FUNCS = {"md5": "md5", "sha1": "sha1", "sha256": "sha256"}
STRING_TYPES = {"domain", "url", "ipv4", "ipv6", "email"}
OBS_TYPES = {"file", "domain-name", "url", "ipv4-addr", "ipv6-addr", "email-addr"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS yara_rules (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, rule_text TEXT NOT NULL, created_at TEXT NOT NULL,
 updated_at TEXT NOT NULL, author TEXT, source_kind TEXT NOT NULL DEFAULT 'ioc', source_ref TEXT, iocs_json TEXT NOT NULL DEFAULT '[]',
 validation_json TEXT NOT NULL DEFAULT '{}', tlp TEXT, indicator_id TEXT, report_id TEXT
);
CREATE INDEX IF NOT EXISTS yara_rules_name ON yara_rules(name);
"""
HOOKS: dict[str, Any] = {}  # testes: "yara_module", "which", "run"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ----------------------------------------------------------------------------- utilidades
def sanitize_name(text: str, prefix: str = "CTI_") -> str:
    """Nome de regra válido: [A-Za-z0-9_], prefixo CTI_, até 128 caracteres."""
    body = re.sub(r"[^A-Za-z0-9_]+", "_", str(text or "")).strip("_") or "regra"
    name = body if body.startswith(prefix) else prefix + body
    return name[:128]


def escape(value: str) -> str:
    """Texto para string YARA entre aspas: escapa \\ e ", controles e bytes não ASCII (\\xNN)."""
    out = []
    for ch in str(value):
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif 32 <= ord(ch) < 127:
            out.append(ch)
        else:
            out.extend(f"\\x{b:02x}" for b in ch.encode("utf-8"))
    return "".join(out)


def _meta_value(v: Any) -> str:
    """Metadado YARA: texto UTF-8 legível (só aspas, barra invertida e controles escapados), truncado antes do escape."""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(v)[:400])
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def classify(value: str) -> dict[str, Any]:
    """Normaliza um IOC (aceita valores desarmados) e devolve {type, value} ou levanta ValueError."""
    raw = refang(str(value or "").strip())
    if EMAIL_RE.fullmatch(raw):
        return {"type": "email", "value": raw.lower()}
    ioc = normalize(raw)
    if ioc.type == "cve":
        raise ValueError("CVE não vira regra YARA (não é artefato nem string observável)")
    return {"type": ioc.type, "value": ioc.value}


def _registered(domain: str) -> str:
    parts = domain.lower().split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain


def generic_reason(item: dict[str, Any]) -> str | None:
    """Motivo para descartar IOCs genéricos demais (ou None)."""
    t, v = item["type"], item["value"]
    if t in ("ipv4", "ipv6"):
        ip = ipaddress.ip_address(v)
        if any(ip in n for n in NON_PUBLIC if n.version == ip.version) or ip.is_multicast or ip.is_unspecified:
            return "IP privado/reservado (geraria falsos positivos)"
        return None
    if t == "domain":
        if v in GENERIC_DOMAINS or _registered(v) in GENERIC_DOMAINS:
            return "domínio comum/legítimo demais para assinatura"
    if t == "email" and v.split("@", 1)[1] in GENERIC_EMAIL_DOMAINS and len(v.split("@", 1)[0]) < 4:
        return "e-mail genérico demais"
    if t == "url":
        host = re.sub(r"^https?://", "", v).split("/")[0].split(":")[0]
        if host in GENERIC_DOMAINS and len(v) < 30:
            return "URL de domínio comum sem caminho específico"
    if t in STRING_TYPES and len(v) < MIN_STR:
        return f"string com menos de {MIN_STR} caracteres"
    return None


# ----------------------------------------------------------------------------- montagem
def _strings_for(item: dict[str, Any], idx: int, opts: dict[str, Any]) -> list[tuple[str, str]]:
    mods = ["ascii"]
    if opts.get("wide", True):
        mods.append("wide")
    t, v = item["type"], item["value"]
    if t in ("domain", "email", "url") and opts.get("nocase", True):
        mods.append("nocase")
    m = " ".join(mods)
    if t == "url":
        out = [(f"$u{idx}", f'"{escape(v)}" {m}')]
        rest = re.sub(r"^https?://", "", v, flags=re.I)
        host, _, path = rest.partition("/")
        host = host.split(":")[0]
        if host and len(host) >= MIN_STR and host not in GENERIC_DOMAINS:
            out.append((f"$h{idx}", f'"{escape(host)}" {m}'))
        path = "/" + path if path else ""
        if len(path) >= MIN_STR:
            out.append((f"$p{idx}", f'"{escape(path)}" {m}'))
        return out
    prefix = {"domain": "d", "ipv4": "i", "ipv6": "i", "email": "e"}[t]
    return [(f"${prefix}{idx}", f'"{escape(v)}" {m}')]


def build_rule(name: str, items: list[dict[str, Any]], meta: dict[str, Any], opts: dict[str, Any]) -> str:
    """Uma regra YARA (sem cabeçalho/imports) para os itens dados."""
    strings: list[tuple[str, str]] = []
    hashes: list[str] = []
    for i, it in enumerate(items, 1):
        if it["type"] in HASH_FUNCS:
            cond = f'hash.{HASH_FUNCS[it["type"]]}(0, filesize) == "{it["value"].lower()}"'
            if opts.get("filesize", True) and isinstance(it.get("size"), int) and it["size"] > 0:
                cond = f"(filesize == {it['size']} and {cond})"
            hashes.append(cond)
        elif it["type"] in STRING_TYPES:
            strings.extend(_strings_for(it, i, opts))
    lines = [f"rule {sanitize_name(name)}", "{", "    meta:"]
    lines += [f"        {k} = {_meta_value(v)}" for k, v in meta.items() if v not in (None, "")]
    if strings:
        lines.append("    strings:")
        lines += [f"        {sid} = {body}" for sid, body in strings]
    conds = list(hashes)
    if strings:
        conds.append("any of them")
    lines += ["    condition:", "        " + ("\n        or ".join(conds) if conds else "false"), "}"]
    return "\n".join(lines)


def assemble(rules: list[str]) -> str:
    imports = 'import "hash"\n\n' if any("hash." in r for r in rules) else ""
    return HEADER + "\n" + imports + "\n\n".join(rules) + "\n"


# ----------------------------------------------------------------------------- contexto (investigações e grafo)
def _evidence_for(value: str) -> dict[str, Any]:
    from .db import connection
    try:
        with connection() as c:
            row = c.execute("SELECT evidence_json FROM investigations WHERE lower(indicator)=? ORDER BY id DESC LIMIT 1",
                            (value.lower(),)).fetchone()
        return json.loads(row[0]) if row else {}
    except (sqlite3.Error, ValueError):
        return {}


def file_context(hash_value: str) -> dict[str, Any]:
    """Tamanho e nomes de regras YARA que casaram (MalwareBazaar) para um hash, a partir da última investigação."""
    ev = _evidence_for(hash_value)
    size, refs = None, []
    mb = (ev.get("malwarebazaar") or {}).get("data") or {}
    for s in (mb.get("samples") or []) if isinstance(mb, dict) else []:
        hs = {str(s.get(k) or "").lower() for k in ("sha256_hash", "md5_hash", "sha1_hash")}
        if hash_value.lower() not in hs:
            continue
        if isinstance(s.get("file_size"), int):
            size = s["file_size"]
        for y in s.get("yara_rules") or []:
            if isinstance(y, dict) and y.get("rule_name"):
                refs.append({"rule_name": str(y["rule_name"])[:120], "author": str(y.get("author") or "")[:80] or None,
                             "description": str(y.get("description") or "")[:300] or None,
                             "link": f"https://bazaar.abuse.ch/sample/{s.get('sha256_hash')}/" if s.get("sha256_hash") else None,
                             "source": "MalwareBazaar (regras que casaram com a amostra — somente o nome; conteúdo não é público)"})
    ha = (ev.get("hybrid_analysis") or {}).get("data")
    rows = ha if isinstance(ha, list) else (ha.get("reports") or ha.get("result") or [ha]) if isinstance(ha, dict) else []
    for r in rows:
        if size is None and isinstance(r, dict) and isinstance(r.get("size"), int):
            size = r["size"]
    return {"size": size, "malwarebazaar_rules": refs}


def _obs_item(node: dict[str, Any], raw: dict[str, Any]) -> list[dict[str, Any]]:
    t = node["type"]
    if t == "file":
        hs = raw.get("hashes") or {}
        for algo, key in (("SHA-256", "sha256"), ("SHA-1", "sha1"), ("MD5", "md5")):
            if hs.get(algo):
                return [{"type": key, "value": hs[algo].lower(), "object_id": node["id"]}]
        return []
    mapping = {"domain-name": "domain", "url": "url", "ipv4-addr": "ipv4", "ipv6-addr": "ipv6", "email-addr": "email"}
    if t in mapping and raw.get("value"):
        return [{"type": mapping[t], "value": str(raw["value"]), "object_id": node["id"]}]
    return []


def graph_items(object_id: str) -> dict[str, Any]:
    """Observáveis ligados a um objeto do grafo (1 salto; para grupos, também os do malware que usam)."""
    from .knowledge.store import kb
    with kb() as s:
        center = s.node(object_id)
        if not center:
            raise LookupError("Objeto não encontrado na base de conhecimento")
        raw_c = s.get_raw(object_id) or {}
        if center["type"] in OBS_TYPES:
            return {"center": center, "items": _obs_item(center, raw_c), "reports": [r.get("report") for r in s.sources_of(object_id)]}
        ids: list[str] = []
        if center["type"] == "report":
            ids = [r[0] for r in s.c.execute("SELECT ref_id FROM kb_report_refs WHERE report_id=?", (object_id,))]
        else:
            frontier = [object_id]
            for depth in range(2 if center["type"] in ("intrusion-set", "threat-actor", "campaign") else 1):
                nxt = []
                for oid in frontier:
                    for r in s.c.execute("SELECT source_ref, target_ref, relationship_type FROM kb_relationships "
                                         "WHERE (source_ref=? OR target_ref=?) AND type='relationship'", (oid, oid)):
                        other = r[1] if r[0] == oid else r[0]
                        ids.append(other)
                        if depth == 0 and r[2] == "uses":
                            nxt.append(other)
                frontier = nxt
        items, seen = [], set()
        for oid in ids:
            n = s.node(oid)
            if not n or n["type"] not in OBS_TYPES or oid in seen:
                continue
            seen.add(oid)
            items.extend(_obs_item(n, s.get_raw(oid) or {}))
        reports = [r.get("report") for r in s.sources_of(object_id)]
        if center["type"] == "report":
            reports = [center["name"]] + reports
        return {"center": center, "items": items, "reports": reports}


def _kb_lookup(item: dict[str, Any]) -> dict[str, Any] | None:
    """Observável já existente no grafo para o IOC (para ligar a regra e citar os relatórios de origem)."""
    from .knowledge import stix
    from .knowledge.store import kb
    try:
        sco_type, props = stix.sco_props(item["type"], item["value"])
    except ValueError:
        return None
    with kb() as s:
        if sco_type == "file":
            oid = next((s.find_alias(f"hash:{h}") for h in props["hashes"].values() if s.find_alias(f"hash:{h}")), None)
        else:
            oid = s.find_alias(f"value:{sco_type}:{str(props['value']).lower()}")
        if not oid:
            return None
        return {"id": oid, "reports": [r.get("report") for r in s.sources_of(oid)]}


def third_party_rules(group: str) -> dict[str, Any]:
    """Regras YARA publicadas pelo ransomware.live PRO para o grupo (referência de terceiros, sem modificação)."""
    from . import ransomware_live as rl
    try:
        data = rl.yara(group)
    except Exception as exc:  # noqa: BLE001 — referência opcional; o gerador continua sem ela
        return {"rules": [], "note": f"Regras de referência do ransomware.live indisponíveis: {exc}"}
    return {"rules": data.get("rules", []), "note": data.get("note")}


# ----------------------------------------------------------------------------- geração
def generate(iocs: Iterable[str] = (), object_id: str | None = None, group: str | None = None, author: str | None = None,
             options: dict[str, Any] | None = None, description: str | None = None, tlp: str | None = None,
             confidence: int | None = None) -> dict[str, Any]:
    opts = {"filesize": True, "nocase": True, "wide": True, "single": True, **(options or {})}
    items: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    warnings: list[str] = []
    references: dict[str, Any] = {"malwarebazaar": [], "third_party": [], "reports": []}
    title, source_kind, source_ref = None, "ioc", None
    for v in iocs or []:
        if not str(v or "").strip():
            continue
        try:
            it = classify(v)
        except ValueError as exc:
            skipped.append({"value": str(v)[:200], "reason": str(exc)})
            continue
        known = _kb_lookup(it)
        if known:
            it["object_id"] = known["id"]
            references["reports"].extend(known["reports"])
        items.append(it)
    if object_id:
        g = graph_items(object_id)
        title, source_kind, source_ref = g["center"]["name"], g["center"]["type"], object_id
        items.extend(g["items"])
        references["reports"] = [r for r in g["reports"] if r]
        if not g["items"] and g["center"]["type"] not in OBS_TYPES:
            warnings.append("Nenhum observável (hash, domínio, URL, IP, e-mail) ligado a este objeto no grafo.")
    if group:
        from . import ransomware_live as rl
        gname = rl._group_name(group)
        title, source_kind, source_ref = title or gname, "grupo", source_ref or gname
        tp = third_party_rules(gname)
        references["third_party"] = tp["rules"]
        if tp.get("note"):
            warnings.append(tp["note"])
        if not object_id:
            from .knowledge.store import kb
            with kb() as s:
                oid = s.find_named(("intrusion-set", "threat-actor"), gname)
            if oid:
                g = graph_items(oid)
                items.extend(g["items"])
                references["reports"] = [r for r in g["reports"] if r]
    # deduplica e filtra genéricos
    uniq, seen = [], set()
    for it in items:
        key = (it["type"], it["value"].lower())
        if key in seen:
            continue
        seen.add(key)
        why = generic_reason(it)
        if why:
            skipped.append({"value": it["value"], "reason": why})
            continue
        if it["type"] in HASH_FUNCS:
            ctx = file_context(it["value"])
            if ctx["size"]:
                it["size"] = ctx["size"]
            references["malwarebazaar"].extend(dict(r, sample=it["value"]) for r in ctx["malwarebazaar_rules"])
        uniq.append(it)
    for s in skipped:
        warnings.append(f"Ignorado {s['value']}: {s['reason']}")
    if not uniq:
        return {"ok": False, "text": "", "rules": [], "items": [], "skipped": skipped, "warnings": warnings or ["Nenhum IOC utilizável."],
                "references": references, "options": opts}
    cfg_tlp = tlp or os.getenv("CTI_KB_DEFAULT_TLP", "TLP:AMBER")
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    refs = list(dict.fromkeys(str(r) for r in references["reports"] if r))
    refs_txt = "; ".join(r if len(r) <= 90 else r[:87] + "…" for r in refs[:3]) + (f" (+{len(refs) - 3} relatório(s))" if len(refs) > 3 else "")
    base_meta = {"author": author or "CTI", "date": today, "reference": refs_txt[:400] or "CTI — investigação local",
                 "tlp": cfg_tlp, "confidence": int(confidence if confidence is not None else (70 if object_id or group else 60)),
                 "cti_version": __version__}
    rules: list[dict[str, Any]] = []
    if opts.get("single", True) or len(uniq) == 1:
        types = sorted({it["type"] for it in uniq})
        label = title or (uniq[0]["value"] if len(uniq) == 1 else f"{len(uniq)}_iocs_{today}")
        name = sanitize_name(label)
        meta = {"description": description or (f"IOCs ligados a {title} no grafo de conhecimento do CTI" if title else
                                                f"IOC(s) investigado(s) no CTI: {', '.join(it['value'] for it in uniq[:3])}"
                                                + ("…" if len(uniq) > 3 else "")),
                **base_meta, "ioc_type": ",".join(types)}
        rules.append({"name": name, "text": build_rule(name, uniq, meta, opts), "iocs": uniq})
    else:
        used: set[str] = set()
        for it in uniq:
            name = sanitize_name(f"{it['type']}_{it['value']}")
            while name in used:
                name = sanitize_name(name + "_x")
            used.add(name)
            meta = {"description": description or f"IOC {it['type']} investigado no CTI: {it['value']}", **base_meta, "ioc_type": it["type"]}
            rules.append({"name": name, "text": build_rule(name, [it], meta, opts), "iocs": [it]})
    text = assemble([r["text"] for r in rules])
    return {"ok": True, "text": text, "rules": [{"name": r["name"], "iocs": r["iocs"]} for r in rules], "items": uniq,
            "skipped": skipped, "warnings": warnings, "references": references, "options": opts,
            "source": {"kind": source_kind, "ref": source_ref, "title": title}, "header": HEADER}


# ----------------------------------------------------------------------------- validação
_STR_DECL = re.compile(r'(\$[A-Za-z0-9_]*)\s*=\s*("(?:[^"\\]|\\.)*"|\{[^}]*\}|/(?:[^/\\\n]|\\.)+/[is]*)((?:[ \t]+[A-Za-z_][A-Za-z0-9_]*(?:\([^)]*\))?)*)')
KNOWN_MODS = {"ascii", "wide", "nocase", "fullword", "private", "xor", "base64", "base64wide"}


def _blank_strings(text: str) -> str:
    """Troca o conteúdo de strings literais por espaços (mesmo comprimento), para localizar seções e referências."""
    return re.sub(r'"(?:[^"\\\n]|\\.)*"', lambda m: '"' + " " * (len(m.group(0)) - 2) + '"', text)


def _strip_comments(text: str) -> str:
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            out.append(" ")
            i = n if j < 0 else j + 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def basic_check(text: str) -> dict[str, Any]:
    """Verificador sintático básico (sem o YARA): chaves, seções, identificadores de strings e imports."""
    errors: list[str] = []
    warnings: list[str] = []
    src = _strip_comments(text or "")
    blank = _blank_strings(src)
    if blank.count("{") != blank.count("}"):
        errors.append("Chaves desbalanceadas ({ }).")
    if blank.count("(") != blank.count(")"):
        errors.append("Parênteses desbalanceados.")
    imports = set(re.findall(r'^\s*import\s+"([a-z0-9_]+)"', src, flags=re.M))
    heads = list(re.finditer(r"(?:^|\n)\s*(?:(?:private|global)\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*[A-Za-z0-9_ ]+)?\s*\{", blank))
    if not heads:
        errors.append("Nenhuma regra encontrada (esperado: rule NOME { ... }).")
    names = [h.group(1) for h in heads]
    for dup in sorted({n for n in names if names.count(n) > 1}):
        errors.append(f"Regra duplicada: {dup}.")
    for n in names:
        if len(n) > 128:
            errors.append(f"Nome de regra longo demais: {n[:40]}…")
    used_modules: set[str] = set()
    for h in heads:
        start, depth, j = h.end(), 1, h.end()
        while j < len(blank) and depth:
            if blank[j] == "{":
                depth += 1
            elif blank[j] == "}":
                depth -= 1
            j += 1
        bbody, body, rname = blank[start:j - 1], src[start:j - 1], h.group(1)
        marks = [(m.group(1), m.start(), m.end()) for m in re.finditer(r"\b(meta|strings|condition)\s*:", bbody)]
        secs = [m[0] for m in marks]
        if "condition" not in secs:
            errors.append(f"{rname}: seção condition ausente.")
            continue
        order = {"meta": 0, "strings": 1, "condition": 2}
        if [order[x] for x in secs] != sorted(order[x] for x in secs) or len(set(secs)) != len(secs):
            errors.append(f"{rname}: seções fora de ordem ou repetidas (meta → strings → condition).")
        part = {}
        for i, (name, _, end) in enumerate(marks):
            stop = marks[i + 1][1] if i + 1 < len(marks) else len(body)
            part[name] = (body[end:stop], bbody[end:stop])
        declared: list[str] = []
        if "strings" in part:
            raw, braw = part["strings"]
            rest = raw
            for m in _STR_DECL.finditer(raw):
                declared.append(m.group(1))
                mods = [w.split("(")[0] for w in m.group(3).split()]
                bad = sorted(set(mods) - KNOWN_MODS)
                if bad:
                    errors.append(f"{rname}: modificador desconhecido em {m.group(1)}: {', '.join(bad)}")
                rest = rest.replace(m.group(0), " ", 1)
            if rest.strip():
                errors.append(f"{rname}: declaração de string inválida: {rest.strip()[:80]}")
            if not declared:
                errors.append(f"{rname}: seção strings sem declarações.")
        for d in sorted({d for d in declared if declared.count(d) > 1 and d != "$"}):
            errors.append(f"{rname}: identificador de string duplicado {d}.")
        cond = part["condition"][1]
        if not cond.strip():
            errors.append(f"{rname}: condição vazia.")
        refs = set(re.findall(r"[$#@!]([A-Za-z0-9_]*\*?)", cond))
        uses_them = bool(re.search(r"\bthem\b", cond))
        for r in refs:
            if r.endswith("*"):
                if not any(d[1:].startswith(r[:-1]) for d in declared):
                    errors.append(f"{rname}: nenhum identificador corresponde a ${r}.")
            elif r and "$" + r not in declared:
                errors.append(f"{rname}: string ${r} usada na condição e não declarada.")
        if uses_them and not declared:
            errors.append(f"{rname}: condição usa 'them' sem seção strings.")
        if declared and not uses_them:
            for d in declared:
                nm = d[1:]
                if nm and not any(r == nm or (r.endswith("*") and nm.startswith(r[:-1])) for r in refs):
                    errors.append(f"{rname}: string {d} declarada e não usada na condição (o YARA recusa).")
        for mod in set(re.findall(r"\b(hash|pe|math|elf|dotnet|cuckoo|magic|time|console|string)\s*\.", cond)):
            used_modules.add(mod)
            if mod not in imports:
                errors.append(f'{rname}: módulo "{mod}" usado sem import "{mod}".')
    for mod in imports - used_modules:
        warnings.append(f'import "{mod}" não utilizado.')
    return {"ok": not errors, "errors": errors, "warnings": warnings, "rules": names}


def _yara_module():
    if "yara_module" in HOOKS:
        return HOOKS["yara_module"]
    try:
        import yara  # type: ignore
        return yara
    except ImportError:
        return None


def _which(name: str) -> str | None:
    return HOOKS["which"](name) if "which" in HOOKS else shutil.which(name)


def _work_dir() -> Path:
    d = Path(settings().db_path).resolve().parent / "yara_tmp"
    d.mkdir(parents=True, exist_ok=True)
    return d


def validate(text: str) -> dict[str, Any]:
    """Compila com yara-python, senão com yarac/yara (subprocesso, sem shell), senão verificação básica."""
    if not str(text or "").strip():
        raise ValueError("Regra vazia.")
    if len(text) > 500_000:
        raise ValueError("Regra grande demais (máximo 500 KB).")
    basic = basic_check(text)
    mod = _yara_module()
    if mod is not None:
        try:
            mod.compile(source=text)
            return {"ok": True, "engine": "yara-python", "status": "compilada com yara-python", "errors": [], "warnings": basic["warnings"],
                    "rules": basic["rules"]}
        except Exception as exc:  # noqa: BLE001 — yara.SyntaxError e afins
            return {"ok": False, "engine": "yara-python", "status": "erro de compilação (yara-python)", "errors": [str(exc)[:500]],
                    "warnings": basic["warnings"], "rules": basic["rules"]}
    binary = _which("yarac") or _which("yara")
    if binary:
        run = HOOKS.get("run", subprocess.run)
        with tempfile.TemporaryDirectory(dir=_work_dir()) as tmp:
            rule = Path(tmp) / "regra.yar"
            rule.write_text(text, encoding="utf-8")
            is_yarac = Path(binary).name.lower().startswith("yarac")
            # yarac compila para arquivo; com o binário yara, a regra é aplicada ao PRÓPRIO arquivo da regra (nunca a dados do usuário)
            args = [binary, str(rule), str(Path(tmp) / "regra.compilada")] if is_yarac else [binary, "-w", str(rule), str(rule)]
            try:
                proc = run(args, capture_output=True, text=True, timeout=30, shell=False)
            except (OSError, subprocess.TimeoutExpired) as exc:
                return {"ok": False, "engine": Path(binary).name, "status": "falha ao executar o compilador YARA",
                        "errors": [str(exc)[:300]], "warnings": basic["warnings"], "rules": basic["rules"]}
        ok = proc.returncode == 0
        msg = (proc.stderr or proc.stdout or "").replace(str(rule), "regra.yar").strip()
        return {"ok": ok, "engine": Path(binary).name, "status": f"compilada com {Path(binary).name}" if ok else f"erro de compilação ({Path(binary).name})",
                "errors": [] if ok else [msg[:800] or f"código {proc.returncode}"], "warnings": basic["warnings"], "rules": basic["rules"]}
    return {**basic, "engine": "basica", "status": "validação básica (YARA não instalado)" + ("" if basic["ok"] else " — com erros")}


# ----------------------------------------------------------------------------- biblioteca
def _run(fn):
    from .db import connection
    with connection() as c:
        c.executescript(SCHEMA)
        return fn(c)


def _row(r: sqlite3.Row) -> dict[str, Any]:
    d = dict(r)
    d["iocs"] = json.loads(d.pop("iocs_json") or "[]")
    d["validation"] = json.loads(d.pop("validation_json") or "{}")
    return d


def list_rules(q: str | None = None, source_kind: str | None = None, limit: int = 500) -> list[dict[str, Any]]:
    sql, args = "SELECT * FROM yara_rules WHERE 1=1", []
    if q:
        sql += " AND (lower(name) LIKE ? OR lower(rule_text) LIKE ? OR lower(COALESCE(source_ref,'')) LIKE ?)"
        args += [f"%{q.lower()}%"] * 3
    if source_kind:
        sql += " AND source_kind=?"
        args.append(source_kind)
    sql += " ORDER BY id DESC LIMIT ?"
    args.append(max(1, min(2000, int(limit))))
    return _run(lambda c: [_row(r) for r in c.execute(sql, args)])


def get_rule(rule_id: int) -> dict[str, Any]:
    row = _run(lambda c: c.execute("SELECT * FROM yara_rules WHERE id=?", (int(rule_id),)).fetchone())
    if not row:
        raise LookupError("Regra não encontrada na biblioteca")
    return _row(row)


def _link_graph(name: str, text: str, iocs: list[dict[str, Any]], source_kind: str, source_ref: str | None,
                author: str | None, tlp: str | None) -> tuple[str | None, str | None]:
    from .knowledge import stix
    from .knowledge.store import kb
    with kb() as s:
        rid = s.report(("yara", name), f"Regra YARA {name} (CTI)", "yara", confidence=60,
                       description=f"Regra YARA gerada no CTI por {author or 'usuário'}; revisar antes de uso em produção.",
                       tlp=tlp, origin="yara", labels=["indicator"])
        iid = stix.stable_id("indicator", "yara", name)
        s.upsert_object({"type": "indicator", "id": iid, "name": name, "pattern": text[:60000], "pattern_type": "yara",
                         "valid_from": stix.now(), "indicator_types": ["malicious-activity"],
                         "description": "Regra YARA gerada automaticamente pelo CTI (revisar e testar antes de usar)."},
                        origin="yara", confidence=60, tlp=tlp, aliases=False)
        s.link(rid, iid, 60, "regra YARA salva na biblioteca")
        targets: list[str] = []
        for it in iocs:
            if it.get("object_id") and s.node(it["object_id"]):
                targets.append(it["object_id"])
            else:
                try:
                    targets.append(s.observable(it["type"], it["value"], origin="yara"))
                except (ValueError, KeyError):
                    continue
        for oid in dict.fromkeys(targets):
            s.relate(iid, "based-on", oid, rid, 60, "regra YARA construída a partir deste observável", "yara")
            s.link(rid, oid, 60, "observável usado na regra YARA")
        if source_ref and source_kind in ("malware", "intrusion-set", "threat-actor", "campaign", "tool") and s.node(source_ref):
            s.relate(iid, "indicates", source_ref, rid, 50, "regra YARA gerada a partir dos observáveis ligados a este objeto", "yara")
        return iid, rid


def save_rule(name: str, text: str, author: str | None = None, source_kind: str = "ioc", source_ref: str | None = None,
              iocs: list[dict[str, Any]] | None = None, tlp: str | None = None) -> dict[str, Any]:
    name = sanitize_name(name)
    v = validate(text)
    if not v["ok"]:
        raise ValueError("Regra com erros de validação: " + "; ".join(v["errors"][:5]))
    clean_iocs = []
    for it in iocs or []:
        try:
            c = classify(it.get("value") if isinstance(it, dict) else it)
            if isinstance(it, dict) and it.get("object_id"):
                c["object_id"] = str(it["object_id"])[:120]
            clean_iocs.append(c)
        except (ValueError, AttributeError):
            continue
    iid, rid = _link_graph(name, text, clean_iocs, source_kind, source_ref, author, tlp)
    now = _now()
    new_id = _run(lambda c: c.execute(
        "INSERT INTO yara_rules(name,rule_text,created_at,updated_at,author,source_kind,source_ref,iocs_json,validation_json,tlp,indicator_id,report_id) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (name, text, now, now, author, (source_kind or "ioc")[:40], (source_ref or "")[:200] or None, json.dumps(clean_iocs, ensure_ascii=False),
         json.dumps(v, ensure_ascii=False), tlp, iid, rid)).lastrowid)
    return get_rule(int(new_id))


def delete_rule(rule_id: int, actor: str | None, is_admin: bool) -> dict[str, Any]:
    r = get_rule(rule_id)
    if not is_admin and r.get("author") and r["author"] != actor:
        raise PermissionError("Somente o autor da regra ou um administrador pode excluí-la.")
    _run(lambda c: c.execute("DELETE FROM yara_rules WHERE id=?", (int(rule_id),)))
    return {"deleted": int(rule_id), "name": r["name"]}


def export_all(rules: list[dict[str, Any]]) -> str:
    """Biblioteca inteira em um único .yar (um import "hash" no topo; cabeçalhos repetidos removidos)."""
    bodies = []
    for r in rules:
        t = re.sub(r'^\s*import\s+"[a-z0-9_]+"\s*$', "", r["rule_text"], flags=re.M)
        t = t.replace(HEADER, "").strip()
        bodies.append(f"// --- {r['name']} (biblioteca CTI #{r['id']}, {r.get('author') or '—'}, {r['created_at'][:10]})\n{t}")
    mods = sorted(set(m for r in rules for m in re.findall(r'^\s*import\s+"([a-z0-9_]+)"', r["rule_text"], flags=re.M)))
    imports = "".join(f'import "{m}"\n' for m in mods)
    return HEADER + "\n" + imports + "\n" + "\n\n".join(bodies) + "\n"
