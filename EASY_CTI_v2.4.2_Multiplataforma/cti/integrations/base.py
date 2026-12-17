from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Any
import requests
from ..config import settings
from ..normalization import IOC
from ..vault import get_runtime_secret


@dataclass
class ConnectorResult:
    source: str
    status: str
    data: Any = None
    error: str | None = None
    note: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class Connector:
    name = "base"
    secret_name: str | None = None
    key_required: bool = True
    supported: set[str] = set()

    def __init__(self, session: requests.Session | None = None, override_key: str = ""):
        self.session = session or requests.Session()
        self.cfg = settings()
        self.override_key = override_key

    @property
    def api_key(self) -> str:
        return self.override_key or (get_runtime_secret(self.secret_name) if self.secret_name else "")

    def ready(self, ioc: IOC) -> ConnectorResult | None:
        if ioc.type not in self.supported:
            return ConnectorResult(self.name, "not_applicable", note=f"Tipo {ioc.type} não suportado")
        if not self.cfg.external_lookups:
            return ConnectorResult(self.name, "disabled", note="Consultas externas desativadas pela configuração local")
        if self.secret_name and self.key_required and not self.api_key:
            return ConnectorResult(self.name, "not_configured", note="Credencial não configurada ou cofre bloqueado")
        return None

    def request(self, method: str, url: str, **kwargs) -> Any:
        kwargs.setdefault("timeout", self.cfg.request_timeout)
        response = self.session.request(method, url, **kwargs)
        response.raise_for_status()
        return response.json()

    def lookup(self, ioc: IOC) -> ConnectorResult:
        raise NotImplementedError

    def safe_lookup(self, ioc: IOC) -> dict[str, Any]:
        blocked = self.ready(ioc)
        if blocked:
            return blocked.to_dict()
        try:
            return self.lookup(ioc).to_dict()
        except requests.Timeout:
            return ConnectorResult(self.name, "error", error="Tempo limite excedido").to_dict()
        except requests.RequestException as exc:
            code = getattr(getattr(exc, "response", None), "status_code", None)
            return ConnectorResult(self.name, "error", error=f"Falha HTTP{f' {code}' if code else ''}").to_dict()
        except Exception as exc:
            return ConnectorResult(self.name, "error", error=f"{type(exc).__name__}: {str(exc)[:180]}").to_dict()
