"""Saída HTTP controlada para feeds e integrações externas (v2.4.0, etapa 3) — ver docs/SECURITY.md.

Regras aplicadas a TODA chamada dos clientes TAXII, feeds RSS/CSV/JSON, CrowdStrike Falcon e Wazuh:

* somente ``https://`` (sem usuário/senha embutidos na URL, sem fragmento);
* a URL de cada feed/integração é fixa e validada quando o administrador a salva e de novo a cada chamada;
* o destino é resolvido e **recusado** se cair em loopback, link-local (inclui 169.254.169.254, metadados de nuvem),
  multicast, reservado, não especificado ou redes internas (RFC 1918, CGNAT 100.64.0.0/10, ULA fc00::/7) — a não ser
  que o host/faixa esteja na lista explícita ``CTI_EGRESS_INTERNAL_ALLOWLIST`` do ``.env`` (ex.: o manager e o indexador
  do Wazuh na rede interna). Essa lista só pode ser mudada por quem administra o servidor, nunca pelo painel;
* redirecionamentos não são seguidos (um 3xx vira erro explicado);
* limite de tamanho da resposta (``CTI_FEED_MAX_BYTES``, padrão 10 MB) e de tempo (``CTI_FEED_TIMEOUT_SECONDS``, padrão 30 s);
* mensagens de erro em português e sem segredos (``redact``).
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
from typing import Any
from urllib.parse import urlsplit

import requests

SESSION_FACTORY = requests.Session  # substituível nos testes/harness (HTTP SIMULADO)
USER_AGENT = "CTI-local/2.4 (+projeto pessoal; feeds e integrações)"
BLOCKED_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
    "::ffff:0:0/96")]
_SECRET_RE = re.compile(r"(?i)(authorization[\"'=:\s]+(?:(?:bearer|basic)\s+)?|bearer\s+|token[\"'=:\s]+|secret[\"'=:\s]+|password[\"'=:\s]+|"
                        r"senha[\"'=:\s]+|client_secret[\"'=:\s]+|api[_-]?key[\"'=:\s]+)([^\s\"'&,;]+)")


class EgressError(ValueError):
    """Destino recusado pela política de saída ou resposta fora dos limites (mensagem em pt-BR, sem segredos)."""


def _int(name: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(os.getenv(name, str(default)))))
    except ValueError:
        return default


def max_bytes() -> int:
    return _int("CTI_FEED_MAX_BYTES", 10 * 1024 * 1024, 64 * 1024, 100 * 1024 * 1024)


def timeout() -> int:
    return _int("CTI_FEED_TIMEOUT_SECONDS", 30, 3, 300)


def redact(text: Any, *secrets: str) -> str:
    out = str(text)
    for s in secrets:
        if s and len(s) >= 4:
            out = out.replace(s, "***")
    return _SECRET_RE.sub(lambda m: m.group(1) + "***", out)[:500]


def internal_allowlist() -> list[str]:
    return [x.strip().lower() for x in os.getenv("CTI_EGRESS_INTERNAL_ALLOWLIST", "").split(",") if x.strip()]


def _allowed_internal(host: str, ip: ipaddress._BaseAddress | None) -> bool:
    for item in internal_allowlist():
        if item == host:
            return True
        if ip is not None:
            try:
                if ip in ipaddress.ip_network(item, strict=False):
                    return True
            except ValueError:
                continue
    return False


def resolve(host: str) -> list[str]:
    """Endereços do host (substituível nos testes: sem rede, os nomes de exemplo são mapeados para faixas de documentação)."""
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(host, None)})
    except (socket.gaierror, UnicodeError):
        return []


RESOLVER = resolve


def _blocked(ip: ipaddress._BaseAddress) -> bool:
    return any(ip in net for net in BLOCKED_NETS if net.version == ip.version)


def validate_url(url: str, *, check_dns: bool = True) -> str:
    """Valida a URL fixa de um feed/integração. Devolve a URL normalizada ou lança ``EgressError``."""
    url = str(url or "").strip()
    if not url or len(url) > 2000:
        raise EgressError("URL vazia ou longa demais.")
    parts = urlsplit(url)
    if parts.scheme.lower() != "https":
        raise EgressError("Somente HTTPS é aceito (http:// e outros esquemas são recusados).")
    if parts.username or parts.password or "@" in parts.netloc:
        raise EgressError("Não inclua usuário/senha na URL: use o cofre.")
    if parts.fragment:
        raise EgressError("URL com fragmento (#) não é aceita.")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise EgressError("URL sem host.")
    try:
        _ = parts.port
    except ValueError:
        raise EgressError("Porta inválida na URL.") from None
    literal = None
    try:
        literal = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        pass
    if literal is not None:
        if _blocked(literal) and not _allowed_internal(host, literal):
            raise EgressError(f"Destino interno/reservado recusado ({host}). Para hosts internos conhecidos (ex.: Wazuh), "
                              "inclua-os em CTI_EGRESS_INTERNAL_ALLOWLIST no .env.")
        return url
    if host in ("localhost", "localhost.localdomain") or host.endswith((".localhost", ".internal.metadata")):
        if not _allowed_internal(host, None):
            raise EgressError("Destino local recusado (localhost).")
    if check_dns:
        addrs = RESOLVER(host)
        if not addrs:
            raise EgressError(f"Não foi possível resolver o host {host}.")
        for a in addrs:
            try:
                ip = ipaddress.ip_address(a)
            except ValueError:
                continue
            if _blocked(ip) and not _allowed_internal(host, ip):
                raise EgressError(f"O host {host} resolve para um endereço interno/reservado ({a}) — recusado. Para hosts internos "
                                  "conhecidos, inclua-os em CTI_EGRESS_INTERNAL_ALLOWLIST no .env.")
    return url


def same_origin(base: str, other: str) -> bool:
    a, b = urlsplit(base), urlsplit(other)
    return (a.scheme.lower(), (a.hostname or "").lower(), a.port or 443) == (b.scheme.lower(), (b.hostname or "").lower(), b.port or 443)


class Response:
    def __init__(self, status: int, headers: dict[str, str], body: bytes, url: str):
        self.status_code, self.headers, self.content, self.url = status, {k.lower(): v for k, v in headers.items()}, body, url

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", "replace")

    def json(self) -> Any:
        import json
        return json.loads(self.content.decode("utf-8-sig"))


def request(method: str, url: str, *, session: requests.Session | None = None, headers: dict[str, str] | None = None,
            params: dict[str, Any] | None = None, data: Any = None, json_body: Any = None, auth: tuple[str, str] | None = None,
            verify: Any = True, limit: int | None = None, timeout_s: int | None = None, check_dns: bool = True,
            secrets: tuple[str, ...] = ()) -> Response:
    """Uma chamada HTTPS dentro da política (sem redirecionamento, com limites). Nunca lança exceção com segredo."""
    validate_url(url, check_dns=check_dns)
    sess = session or SESSION_FACTORY()
    hdrs = {"User-Agent": USER_AGENT, **(headers or {})}
    limit = limit or max_bytes()
    try:
        resp = sess.request(method, url, headers=hdrs, params=params, data=data, json=json_body, auth=auth, verify=verify,
                            timeout=timeout_s or timeout(), allow_redirects=False, stream=True)
    except requests.exceptions.SSLError:
        raise EgressError("Falha de TLS/certificado ao conectar (confira a CA configurada).") from None
    except requests.Timeout:
        raise EgressError(f"Tempo limite excedido ({timeout_s or timeout()} s).") from None
    except requests.RequestException as exc:
        raise EgressError(f"Falha de conexão ({type(exc).__name__}).") from None
    status = int(getattr(resp, "status_code", 0))
    if 300 <= status < 400:
        raise EgressError(f"Redirecionamento recusado (HTTP {status}): configure a URL final do serviço.")
    declared = (getattr(resp, "headers", {}) or {}).get("Content-Length") or (getattr(resp, "headers", {}) or {}).get("content-length")
    if declared and str(declared).isdigit() and int(declared) > limit:
        raise EgressError(f"Resposta maior que o limite ({limit // 1024} KB).")
    chunks, size = [], 0
    it = resp.iter_content(65536) if hasattr(resp, "iter_content") else [getattr(resp, "content", b"")]
    for chunk in it:
        if not chunk:
            continue
        size += len(chunk)
        if size > limit:
            raise EgressError(f"Resposta maior que o limite ({limit // 1024} KB).")
        chunks.append(chunk)
    return Response(status, dict(getattr(resp, "headers", {}) or {}), b"".join(chunks), url)
