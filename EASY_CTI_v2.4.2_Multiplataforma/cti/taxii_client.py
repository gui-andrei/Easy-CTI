"""Cliente TAXII 2.1 (v2.4.0, etapa 3) — ver docs/TAXII.md.

Caminhos da especificação OASIS TAXII 2.1 (seção 4): ``<discovery>`` (ex.: ``/taxii2/``), ``<api-root>/``,
``<api-root>/collections/``, ``<api-root>/collections/{id}/objects/`` (paginação por ``limit``/``next`` com o envelope
``more``/``next`` e filtro ``added_after``; cabeçalhos ``X-TAXII-Date-Added-First``/``-Last``). Todas as requisições
usam ``Accept: application/taxii+json;version=2.1`` e passam pela política de saída (``cti.egress``): HTTPS, URL fixa,
sem redirecionamento, limites de tamanho/tempo. URLs devolvidas pelo servidor (raízes de API) só são seguidas se
estiverem na **mesma origem** da URL configurada.
"""
from __future__ import annotations

import base64
from typing import Any, Iterator
from urllib.parse import urljoin

from . import egress

MEDIA = "application/taxii+json;version=2.1"
STIX_MEDIA = "application/stix+json;version=2.1"


class TaxiiError(RuntimeError):
    pass


class TaxiiClient:
    def __init__(self, url: str, auth_kind: str = "none", secret: str = "", api_key_header: str = "X-API-Key",
                 session=None, max_pages: int = 50, page_size: int = 500):
        self.url = egress.validate_url(url, check_dns=False)
        self.auth_kind, self._secret, self.key_header = auth_kind or "none", secret or "", api_key_header or "X-API-Key"
        self.session, self.max_pages, self.page_size = session, max(1, int(max_pages)), max(1, min(1000, int(page_size)))
        self.pages = 0

    # ------------------------------------------------------------------ HTTP
    def _headers(self) -> dict[str, str]:
        h = {"Accept": MEDIA}
        s = self._secret
        if self.auth_kind == "basic" and s:
            h["Authorization"] = "Basic " + base64.b64encode(s.encode()).decode()
        elif self.auth_kind == "bearer" and s:
            h["Authorization"] = "Bearer " + s
        elif self.auth_kind == "apikey" and s:
            h[self.key_header] = s
        return h

    def _get(self, url: str, params: dict[str, Any] | None = None) -> tuple[dict[str, Any], dict[str, str]]:
        if not egress.same_origin(self.url, url):
            raise TaxiiError("O servidor TAXII indicou uma URL de outra origem — recusada (somente a origem configurada é acessada).")
        try:
            r = egress.request("GET", url, session=self.session, headers=self._headers(), params=params, secrets=(self._secret,))
        except egress.EgressError as exc:
            raise TaxiiError(str(exc)) from None
        if r.status_code in (401, 403):
            raise TaxiiError(f"Servidor TAXII recusou a autenticação (HTTP {r.status_code}). Confira a credencial no cofre.")
        if r.status_code == 404:
            raise TaxiiError("Recurso TAXII não encontrado (HTTP 404). Confira a URL de discovery/raiz/coleção.")
        if r.status_code == 406:
            raise TaxiiError("O servidor não aceitou o tipo de mídia TAXII 2.1 (HTTP 406) — ele suporta TAXII 2.1?")
        if r.status_code == 429:
            raise TaxiiError("Limite de requisições do servidor TAXII atingido (HTTP 429). Tente mais tarde.")
        if r.status_code >= 400:
            raise TaxiiError(f"Servidor TAXII respondeu HTTP {r.status_code}.")
        ctype = r.headers.get("content-type", "").lower()
        if "taxii+json" not in ctype and "json" not in ctype:
            raise TaxiiError(f"Resposta não é TAXII/JSON (Content-Type: {ctype[:60] or 'ausente'}).")
        try:
            data = r.json()
        except ValueError:
            raise TaxiiError("Resposta TAXII com JSON inválido.") from None
        if not isinstance(data, dict):
            raise TaxiiError("Resposta TAXII inesperada (objeto JSON esperado).")
        return data, r.headers

    # ------------------------------------------------------------------ recursos
    def discovery(self) -> dict[str, Any]:
        data, _ = self._get(self.url)
        roots = [urljoin(self.url, str(u)) for u in (data.get("api_roots") or []) if isinstance(u, str)]
        default = urljoin(self.url, str(data["default"])) if isinstance(data.get("default"), str) else None
        return {"title": str(data.get("title") or "")[:200], "description": str(data.get("description") or "")[:500],
                "default": default, "api_roots": [u for u in roots if egress.same_origin(self.url, u)],
                "ignored_roots": [u for u in roots if not egress.same_origin(self.url, u)]}

    @staticmethod
    def _root(api_root: str) -> str:
        return api_root if api_root.endswith("/") else api_root + "/"

    def api_root(self, api_root: str) -> dict[str, Any]:
        data, _ = self._get(self._root(api_root))
        return {"title": str(data.get("title") or "")[:200], "versions": data.get("versions") or [],
                "max_content_length": data.get("max_content_length")}

    def collections(self, api_root: str) -> list[dict[str, Any]]:
        data, _ = self._get(self._root(api_root) + "collections/")
        out = []
        for c in data.get("collections") or []:
            if isinstance(c, dict) and c.get("id"):
                out.append({"id": str(c["id"])[:100], "title": str(c.get("title") or "")[:200],
                            "description": str(c.get("description") or "")[:500], "can_read": bool(c.get("can_read")),
                            "can_write": bool(c.get("can_write")), "media_types": c.get("media_types") or []})
        return out

    def objects(self, api_root: str, collection_id: str, added_after: str | None = None,
                types: list[str] | None = None) -> Iterator[dict[str, Any]]:
        """Páginas de objetos (envelope TAXII 2.1). Cada página: {objects, more, next, date_added_last}."""
        url = self._root(api_root) + f"collections/{collection_id}/objects/"
        nxt: str | None = None
        self.pages = 0
        while self.pages < self.max_pages:
            params: dict[str, Any] = {"limit": self.page_size}
            if added_after:
                params["added_after"] = added_after
            if nxt:
                params["next"] = nxt
            if types:
                params["match[type]"] = ",".join(types)
            data, headers = self._get(url, params)
            self.pages += 1
            objs = [o for o in (data.get("objects") or []) if isinstance(o, dict)]
            more = bool(data.get("more"))
            nxt = str(data.get("next")) if data.get("next") else None
            last = headers.get("x-taxii-date-added-last")
            yield {"objects": objs, "more": more, "next": nxt, "date_added_last": last}
            if not more:
                break
            if not nxt:  # servidores sem "next": continua pelo cabeçalho X-TAXII-Date-Added-Last
                if not last or last == added_after:
                    break
                added_after = last
