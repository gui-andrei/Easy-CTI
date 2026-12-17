from __future__ import annotations

from urllib.parse import quote
import requests
from .base import Connector, ConnectorResult
from ..normalization import IOC, virustotal_url_id


class VirusTotal(Connector):
    name = "virustotal"; secret_name = "VT_API_KEY"
    supported = {"ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"}
    def lookup(self, ioc: IOC) -> ConnectorResult:
        collection = {"ipv4":"ip_addresses","ipv6":"ip_addresses","domain":"domains","url":"urls","md5":"files","sha1":"files","sha256":"files"}[ioc.type]
        identifier = virustotal_url_id(ioc.value) if ioc.type == "url" else quote(ioc.value, safe="")
        data = self.request("GET", f"https://www.virustotal.com/api/v3/{collection}/{identifier}", headers={"x-apikey": self.api_key})
        return ConnectorResult(self.name, "ok", data)


class AbuseIPDB(Connector):
    name = "abuseipdb"; secret_name = "ABUSEIPDB_API_KEY"; supported = {"ipv4", "ipv6"}
    def lookup(self, ioc: IOC) -> ConnectorResult:
        data = self.request("GET", "https://api.abuseipdb.com/api/v2/check", headers={"Key":self.api_key,"Accept":"application/json"}, params={"ipAddress":ioc.value,"maxAgeInDays":90,"verbose":""})
        return ConnectorResult(self.name, "ok", data)


class OTX(Connector):
    name = "otx"; secret_name = "OTX_API_KEY"
    supported = {"ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"}
    def lookup(self, ioc: IOC) -> ConnectorResult:
        kind = {"ipv4":"IPv4","ipv6":"IPv6","domain":"domain","url":"url","md5":"file","sha1":"file","sha256":"file"}[ioc.type]
        data = self.request("GET", f"https://otx.alienvault.com/api/v1/indicators/{kind}/{quote(ioc.value, safe='')}/general", headers={"X-OTX-API-KEY":self.api_key})
        return ConnectorResult(self.name, "ok", data)


class URLScan(Connector):
    name = "urlscan"; secret_name = "URLSCAN_API_KEY"; supported = {"ipv4", "domain", "url"}
    def lookup(self, ioc: IOC) -> ConnectorResult:
        query = f"ip:{ioc.value}" if ioc.type == "ipv4" else f"domain:{ioc.value}" if ioc.type == "domain" else f"page.url:\"{ioc.value}\""
        headers = {"API-Key":self.api_key} if self.api_key else {}
        data = self.request("GET", "https://urlscan.io/api/v1/search/", headers=headers, params={"q":query,"size":25})
        return ConnectorResult(self.name, "ok", data, note="Pesquisa histórica; nenhuma URL foi submetida")


class HybridAnalysis(Connector):
    name = "hybrid_analysis"; secret_name = "HYBRID_ANALYSIS_API_KEY"; supported = {"md5", "sha1", "sha256"}
    URL = "https://www.hybrid-analysis.com/api/v2/search/hash"
    def lookup(self, ioc: IOC) -> ConnectorResult:
        headers = {"api-key": self.api_key, "User-Agent": "Falcon Sandbox", "Accept": "application/json"}
        try:
            data = self.request("GET", self.URL, headers=headers, params={"hash": ioc.value})
        except requests.HTTPError as exc:
            # Versões anteriores da API aceitam apenas POST com formulário.
            if getattr(exc.response, "status_code", None) != 405:
                raise
            data = self.request("POST", self.URL, headers=headers, data={"hash": ioc.value})
        return ConnectorResult(self.name, "ok", data, note="Somente busca por hash; arquivos não são enviados")


class ShodanAPI(Connector):
    """Shodan REST API paga (chave no cofre): banners completos de um IP; somente dados já indexados (passivo)."""
    name = "shodan_api"; secret_name = "SHODAN_API_KEY"; supported = {"ipv4", "ipv6"}
    @property
    def api_key(self) -> str:
        from .. import shodan_api
        return self.override_key or shodan_api._key()
    def ready(self, ioc: IOC) -> ConnectorResult | None:
        blocked = super().ready(ioc)
        if blocked:
            return blocked
        from .. import shodan_api
        if not shodan_api.get_settings()["use_api"]:
            return ConnectorResult(self.name, "disabled", note="Uso da API paga desligado no card do Shodan (InternetDB em uso)")
        return None
    def lookup(self, ioc: IOC) -> ConnectorResult:
        from .. import shodan_api
        try:
            data = shodan_api.host(ioc.value)
        except shodan_api.NotFound:
            return ConnectorResult(self.name, "ok", {"ip": ioc.value, "services": [], "vulns": [], "ports": [], "not_found": True},
                                   note="O Shodan não tem dados indexados para este IP")
        except shodan_api.ShodanError as exc:
            return ConnectorResult(self.name, "error", error=shodan_api.redact(exc)[:240])
        return ConnectorResult(self.name, "ok", data, note="Dados indexados pelo Shodan (API); vulnerabilidades são indexadas — validar no ativo")


class ShodanInternetDB(Connector):
    name = "shodan_internetdb"; secret_name = None; supported = {"ipv4"}
    def ready(self, ioc: IOC) -> ConnectorResult | None:
        blocked = super().ready(ioc)
        if blocked:
            return blocked
        from .. import shodan_api
        if shodan_api.usable():
            return ConnectorResult(self.name, "not_applicable", note="Shodan API paga em uso (InternetDB é a alternativa gratuita sem chave)")
        return None
    def lookup(self, ioc: IOC) -> ConnectorResult:
        data = self.request("GET", f"https://internetdb.shodan.io/{ioc.value}")
        return ConnectorResult(self.name, "ok", data, note="Dados publicamente indexados; validar no ativo")


class NVD(Connector):
    name = "nvd"; secret_name = "NVD_API_KEY"; key_required = False; supported = {"cve"}
    def lookup(self, ioc: IOC) -> ConnectorResult:
        headers = {}
        if self.api_key: headers["apiKey"] = self.api_key
        data = self.request("GET", "https://services.nvd.nist.gov/rest/json/cves/2.0", headers=headers, params={"cveId":ioc.value})
        return ConnectorResult(self.name, "ok", data)


from .malwarebazaar import MalwareBazaar  # noqa: E402,F401  (reexportado)
