from __future__ import annotations

import base64
import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

HASHES = {32: "md5", 40: "sha1", 64: "sha256"}
DOMAIN_RE = re.compile(r"(?=^.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
TOKEN_RE = re.compile(
    r"hxxps?://[^\s,;]+|https?://[^\s,;]+|(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})|"
    r"CVE-\d{4}-\d{4,}|(?:\d{1,3}\.){3}\d{1,3}|(?:[a-zA-Z0-9-]+\[\.\]|[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}",
    re.I,
)


@dataclass(frozen=True)
class IOC:
    raw: str
    value: str
    type: str


def refang(value: str) -> str:
    value = value.strip().strip("\"'")
    value = re.sub(r"\[(?:\.|dot)\]", ".", value, flags=re.I)
    value = re.sub(r"\((?:\.|dot)\)", ".", value, flags=re.I)
    value = re.sub(r"^hxxps://", "https://", value, flags=re.I)
    value = re.sub(r"^hxxp://", "http://", value, flags=re.I)
    return value


def normalize(value: str) -> IOC:
    raw = str(value or "").strip()
    if not raw or len(raw) > 4096:
        raise ValueError("Indicador vazio ou maior que 4096 caracteres")
    candidate = refang(raw)
    if CVE_RE.fullmatch(candidate):
        return IOC(raw, candidate.upper(), "cve")
    compact = candidate.lower()
    if re.fullmatch(r"[a-f0-9]+", compact) and len(compact) in HASHES:
        return IOC(raw, compact, HASHES[len(compact)])
    try:
        ip = ipaddress.ip_address(candidate.strip("[]"))
        return IOC(raw, ip.compressed, "ipv4" if ip.version == 4 else "ipv6")
    except ValueError:
        pass
    if "://" in candidate:
        parts = urlsplit(candidate)
        if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
            raise ValueError("URL inválida ou esquema não permitido")
        host = parts.hostname.encode("idna").decode("ascii").lower()
        port = f":{parts.port}" if parts.port else ""
        netloc = host + port
        path = parts.path or "/"
        clean = urlunsplit((parts.scheme.lower(), netloc, path, parts.query, ""))
        return IOC(raw, clean, "url")
    domain = candidate.rstrip(".").encode("idna").decode("ascii").lower()
    if DOMAIN_RE.fullmatch(domain):
        return IOC(raw, domain, "domain")
    raise ValueError("Tipo de indicador não reconhecido")


def extract_iocs(text: str) -> list[IOC]:
    found: dict[tuple[str, str], IOC] = {}
    for token in TOKEN_RE.findall(str(text or "")):
        try:
            ioc = normalize(token.rstrip(".);]"))
            found[(ioc.type, ioc.value)] = ioc
        except ValueError:
            continue
    return list(found.values())


def virustotal_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
