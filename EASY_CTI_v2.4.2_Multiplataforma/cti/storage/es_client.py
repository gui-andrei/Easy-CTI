"""Cliente HTTP mínimo para Elasticsearch 8.x / OpenSearch 2.x (v2.4.0) — REST puro via ``requests``.

Sem o cliente oficial (nenhuma dependência nova). Regras de segurança:

* TLS ligado por padrão (``CTI_ES_VERIFY_TLS=true``); desligar a verificação exige a opção explícita e gera aviso
  em todo status/log (nunca em silêncio). ``http://`` só com ``CTI_ES_ALLOW_HTTP=true`` e apenas em loopback.
* Credenciais **somente no cofre**: ``ELASTICSEARCH_API_KEY`` (preferida) ou ``ELASTICSEARCH_CREDENTIALS``
  (``usuário:senha``). Nunca na URL, nunca em logs/erros (``redact``).
* URL validada (sem credenciais, sem consulta/fragmento). Rede local/privada e loopback são aceitas porque o
  cluster é infraestrutura local do CTI; endereço público só com ``CTI_ES_ALLOW_REMOTE_URL=true``. A URL vem do
  ``.env`` — nenhuma rota da API aceita URL do usuário (sem SSRF pela interface).
"""
from __future__ import annotations

import base64
import ipaddress
import json
import logging
import os
import re
import socket
import time
from typing import Any
from urllib.parse import urlsplit

import requests

log = logging.getLogger("cti.storage")

SECRET_API_KEY = "ELASTICSEARCH_API_KEY"
SECRET_CREDENTIALS = "ELASTICSEARCH_CREDENTIALS"
# Fábrica de sessões HTTP (os testes de contrato SIMULADOS trocam por um cluster falso em memória).
TRANSPORT = requests.Session
MAX_BYTES = 50 * 1024 * 1024


def _bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(os.getenv(name, str(default)))))
    except ValueError:
        return default


def config() -> dict[str, Any]:
    prefix = re.sub(r"[^a-z0-9_-]", "", os.getenv("CTI_ES_INDEX_PREFIX", "cti-").strip().lower()) or "cti-"
    if not prefix.endswith("-"):
        prefix += "-"
    return {
        "url": os.getenv("CTI_ES_URL", "https://127.0.0.1:9200").strip().rstrip("/"),
        "prefix": prefix,
        "verify_tls": _bool("CTI_ES_VERIFY_TLS", True),
        "ca_cert": os.getenv("CTI_ES_CA_CERT", "").strip(),
        "allow_http": _bool("CTI_ES_ALLOW_HTTP", False),
        "allow_remote_url": _bool("CTI_ES_ALLOW_REMOTE_URL", False),
        "timeout": _int("CTI_ES_TIMEOUT", 10, 2, 120),
        "bulk_timeout": _int("CTI_ES_BULK_TIMEOUT", 60, 5, 600),
        "bulk_size": _int("CTI_ES_BULK_SIZE", 500, 10, 5000),
        "shards": _int("CTI_ES_SHARDS", 1, 1, 50),
        "replicas": _int("CTI_ES_REPLICAS", 0, 0, 5),
        "raw_retention_days": _int("CTI_ES_RAW_RETENTION_DAYS", 90, 1, 3650),
        "news_retention_days": _int("CTI_ES_NEWS_RETENTION_DAYS", 365, 1, 3650),
        "rollover_max_age": os.getenv("CTI_ES_ROLLOVER_MAX_AGE", "30d").strip() or "30d",
        "evidence_max_chars": _int("CTI_ES_EVIDENCE_MAX_CHARS", 8000, 500, 100000),
        "audit_mirror": _bool("CTI_ES_AUDIT_MIRROR", False),
        "retries": _int("CTI_ES_RETRIES", 2, 0, 5),
    }


# ----------------------------------------------------------------------------- erros (mensagens em pt-BR, sem segredos)
class StorageError(Exception):
    status = 502
    code = "es_error"


class StorageConfigError(StorageError):
    status = 409
    code = "es_config"


class StorageUnavailable(StorageError):
    status = 502
    code = "es_unavailable"


class StorageTLSError(StorageError):
    status = 502
    code = "es_tls"


class StorageAuthError(StorageError):
    status = 502
    code = "es_auth"


class StorageForbidden(StorageError):
    status = 502
    code = "es_forbidden"


class StorageRateLimited(StorageError):
    status = 503
    code = "es_rate_limited"


class StorageServerError(StorageError):
    status = 502
    code = "es_server"


class StorageClusterRed(StorageError):
    status = 503
    code = "es_cluster_red"


class StorageRequestError(StorageError):
    status = 502
    code = "es_request"

    def __init__(self, message: str, http_status: int = 400, body: Any = None):
        super().__init__(message)
        self.http_status = http_status
        self.body = body


_SECRET_PATTERNS = [
    (re.compile(r"(?i)(authorization['\"]?\s*[:=]\s*['\"]?)(apikey|basic|bearer)\s+[A-Za-z0-9+/=._:-]+"), r"\1\2 ***"),
    (re.compile(r"(?i)\b(ApiKey|Basic|Bearer)\s+[A-Za-z0-9+/=._-]{8,}"), r"\1 ***"),
    (re.compile(r"(?i)(password|senha|api_key|apikey)(['\"]?\s*[:=]\s*['\"]?)[^\s'\",}]+"), r"\1\2***"),
    (re.compile(r"(https?://)[^/@\s]+@"), r"\1***@"),
]


def redact(text: Any, secrets_: list[str] | None = None) -> str:
    """Remove credenciais de qualquer texto (cabeçalhos, usuário:senha na URL, valores do cofre)."""
    s = str(text or "")
    for pat, rep in _SECRET_PATTERNS:
        s = pat.sub(rep, s)
    for value in secrets_ if secrets_ is not None else _secret_values():
        if value and len(value) >= 4:
            s = s.replace(value, "***")
            for part in value.split(":"):
                if len(part) >= 6:
                    s = s.replace(part, "***")
    return s


def _secret_values() -> list[str]:
    try:
        from ..vault import get_runtime_secret
        vals = [get_runtime_secret(SECRET_API_KEY), get_runtime_secret(SECRET_CREDENTIALS)]
    except Exception:  # noqa: BLE001 - redação nunca pode falhar
        return []
    out = [v for v in vals if v]
    for v in list(out):
        try:
            out.append(base64.b64encode(v.encode()).decode())
        except Exception:  # noqa: BLE001
            pass
    return out


# ----------------------------------------------------------------------------- validação da URL
# Redes "locais" aceitas sem CTI_ES_ALLOW_REMOTE_URL: loopback, RFC 1918, CGNAT, link-local e ULA IPv6.
# (ipaddress.is_private também inclui faixas de documentação/reservadas — por isso a lista explícita.)
LOCAL_NETS = [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                                 "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]


def _is_local(host: str) -> bool:
    if host in {"localhost", "localhost.localdomain"}:
        return True
    try:
        return _is_local_ip(str(ipaddress.ip_address(host.strip("[]"))))
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    addrs = {i[4][0] for i in infos}
    return bool(addrs) and all(_is_local_ip(a) for a in addrs)


def _is_local_ip(a: str) -> bool:
    try:
        ip = ipaddress.ip_address(a.split("%")[0])
    except ValueError:
        return False
    return any(ip.version == n.version and ip in n for n in LOCAL_NETS)


def _is_loopback(host: str) -> bool:
    if host in {"localhost"}:
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def validate_url(url: str, cfg: dict[str, Any] | None = None) -> str:
    cfg = cfg or config()
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise StorageConfigError("CTI_ES_URL inválida: use https://host:porta (ex.: https://127.0.0.1:9200).")
    if parts.username or parts.password or "@" in parts.netloc:
        raise StorageConfigError("CTI_ES_URL não pode conter usuário/senha. Cadastre as credenciais no cofre "
                                 f"({SECRET_API_KEY} ou {SECRET_CREDENTIALS}).")
    if parts.query or parts.fragment:
        raise StorageConfigError("CTI_ES_URL não pode ter parâmetros de consulta nem fragmento.")
    if parts.path not in ("", "/"):
        raise StorageConfigError("CTI_ES_URL deve apontar para a raiz do cluster (sem caminho).")
    host = parts.hostname
    if parts.scheme == "http":
        if not cfg["allow_http"]:
            raise StorageConfigError("CTI_ES_URL usa http:// sem TLS. O Elasticsearch 8.x usa TLS por padrão: use https://. "
                                     "Somente para laboratório em loopback: CTI_ES_ALLOW_HTTP=true.")
        if not _is_loopback(host):
            raise StorageConfigError("http:// (sem TLS) só é aceito em loopback (127.0.0.1/localhost).")
    if not cfg["allow_remote_url"] and not _is_local(host):
        raise StorageConfigError(f"CTI_ES_URL aponta para endereço público ({host}). O cluster do CTI deve ficar em loopback ou "
                                 "rede privada; para outro endereço defina CTI_ES_ALLOW_REMOTE_URL=true conscientemente.")
    return f"{parts.scheme}://{parts.netloc}"


def tls_warning(cfg: dict[str, Any] | None = None) -> str | None:
    cfg = cfg or config()
    if cfg["url"].startswith("http://"):
        return "ATENÇÃO: conexão com o Elasticsearch SEM TLS (http://, somente laboratório em loopback)."
    if not cfg["verify_tls"]:
        return ("ATENÇÃO: verificação do certificado TLS do Elasticsearch DESLIGADA (CTI_ES_VERIFY_TLS=false). "
                "Use CTI_ES_CA_CERT com a CA do cluster e volte para true.")
    return None


# ----------------------------------------------------------------------------- credenciais (somente cofre)
def auth_header() -> tuple[dict[str, str], str]:
    """Cabeçalho de autenticação a partir do cofre. Retorna (cabeçalhos, método) — método: api_key | basic | none."""
    from ..vault import get_runtime_secret
    api_key = (get_runtime_secret(SECRET_API_KEY) or "").strip()
    if api_key:
        token = api_key
        if ":" in api_key:  # formato "id:api_key" → base64 (o campo "encoded" do Elasticsearch já vem pronto)
            token = base64.b64encode(api_key.encode()).decode()
        return {"Authorization": f"ApiKey {token}"}, "api_key"
    cred = (get_runtime_secret(SECRET_CREDENTIALS) or "").strip()
    if cred and ":" in cred:
        return {"Authorization": "Basic " + base64.b64encode(cred.encode()).decode()}, "basic"
    return {}, "none"


def credentials_state() -> dict[str, Any]:
    from ..vault import get_runtime_secret, is_unlocked
    if not is_unlocked():
        return {"vault_unlocked": False, "method": None,
                "message": "Cofre bloqueado: as credenciais do Elasticsearch ficam no cofre. Entre no cofre em Configurações."}
    _, method = auth_header()
    msg = {"api_key": f"API key ({SECRET_API_KEY}) no cofre", "basic": f"usuário/senha ({SECRET_CREDENTIALS}) no cofre",
           "none": f"nenhuma credencial no cofre — cadastre {SECRET_API_KEY} (preferida) ou {SECRET_CREDENTIALS}"}[method]
    return {"vault_unlocked": True, "method": method, "message": msg}


# ----------------------------------------------------------------------------- cliente
class EsClient:
    def __init__(self, cfg: dict[str, Any] | None = None, flavor: str = "elasticsearch"):
        self.cfg = cfg or config()
        self.flavor = flavor
        self.base = validate_url(self.cfg["url"], self.cfg)
        self._session = None
        self.last_request: dict[str, Any] | None = None

    @property
    def product(self) -> str:
        return "OpenSearch" if self.flavor == "opensearch" else "Elasticsearch"

    def _verify(self) -> Any:
        if not self.cfg["verify_tls"]:
            return False
        return self.cfg["ca_cert"] or True

    def session(self):
        if self._session is None:
            self._session = TRANSPORT()
        return self._session

    def request(self, method: str, path: str, body: Any = None, params: dict | None = None, ndjson: list | None = None,
                ok: tuple[int, ...] = (), timeout: int | None = None) -> Any:
        headers = {"Accept": "application/json", "User-Agent": "CTI/2.4"}
        auth, _ = auth_header()
        headers.update(auth)
        data = None
        if ndjson is not None:
            headers["Content-Type"] = "application/x-ndjson"
            data = ("\n".join(json.dumps(x, ensure_ascii=False, separators=(",", ":")) for x in ndjson) + "\n").encode("utf-8")
        elif body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        url = self.base + (path if path.startswith("/") else "/" + path)
        self.last_request = {"method": method, "path": path, "params": dict(params or {})}
        attempts = self.cfg["retries"] + 1
        for attempt in range(attempts):
            try:
                resp = self.session().request(method, url, params=params, data=data, headers=headers,
                                              timeout=timeout or self.cfg["timeout"], verify=self._verify(), allow_redirects=False)
            except requests.exceptions.SSLError:
                raise StorageTLSError(f"Falha na verificação TLS do {self.product} em {self.base}. Configure CTI_ES_CA_CERT com "
                                      "a CA do cluster (no Docker de laboratório: certs/ca/ca.crt).") from None
            except requests.Timeout:
                if attempt + 1 < attempts:
                    time.sleep(0.2 * (attempt + 1))
                    continue
                raise StorageUnavailable(f"Tempo limite ao acessar o {self.product} em {self.base}.") from None
            except requests.RequestException as exc:
                raise StorageUnavailable(f"{self.product} inacessível em {self.base} ({type(exc).__name__}). "
                                         "Confira se o cluster está no ar (docs/ELASTICSEARCH.md).") from None
            code = int(getattr(resp, "status_code", 0) or 0)
            if code in (429, 502, 503, 504) and attempt + 1 < attempts and code not in ok:
                retry_after = 0.0
                try:
                    retry_after = min(5.0, float((getattr(resp, "headers", {}) or {}).get("Retry-After") or 0))
                except (TypeError, ValueError):
                    retry_after = 0.0
                time.sleep(retry_after or 0.3 * (attempt + 1))
                continue
            break
        raw = getattr(resp, "content", b"") or b""
        if len(raw) > MAX_BYTES:
            raise StorageServerError(f"Resposta do {self.product} maior que o limite.")
        try:
            payload = json.loads(raw.decode("utf-8")) if raw else {}
        except ValueError:
            payload = {"raw": raw[:300].decode("utf-8", "replace")}
        if code < 400 or code in ok:
            return payload
        reason = ""
        if isinstance(payload, dict):
            err = payload.get("error")
            if isinstance(err, dict):
                reason = f"{err.get('type') or ''}: {err.get('reason') or ''}".strip(": ")
            elif err:
                reason = str(err)
        reason = redact(reason)[:240]
        if code == 401:
            raise StorageAuthError(f"Credenciais do {self.product} recusadas (HTTP 401). Confira {SECRET_API_KEY} ou "
                                   f"{SECRET_CREDENTIALS} no cofre (o cofre precisa estar aberto).")
        if code == 403:
            raise StorageForbidden(f"Permissão insuficiente no {self.product} (HTTP 403). O papel do CTI precisa dos privilégios "
                                   f"documentados nos índices {self.cfg['prefix']}* (docs/ELASTICSEARCH.md)." +
                                   (f" Detalhe: {reason}" if reason else ""))
        if code == 429:
            raise StorageRateLimited(f"{self.product} sobrecarregado (HTTP 429). Tente novamente em instantes ou reduza "
                                     "CTI_ES_BULK_SIZE.")
        if code >= 500:
            raise StorageServerError(f"Erro interno do {self.product} (HTTP {code})." + (f" Detalhe: {reason}" if reason else ""))
        raise StorageRequestError(f"Requisição recusada pelo {self.product} (HTTP {code})." + (f" Detalhe: {reason}" if reason else ""),
                                  code, payload)

    # atalhos
    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def put(self, path, body=None, **kw):
        return self.request("PUT", path, body=body, **kw)

    def post(self, path, body=None, **kw):
        return self.request("POST", path, body=body, **kw)

    def bulk(self, actions: list, refresh: str | None = "wait_for") -> dict[str, Any]:
        params = {"refresh": refresh} if refresh else None
        return self.request("POST", "/_bulk", ndjson=actions, params=params, timeout=self.cfg["bulk_timeout"])
