from __future__ import annotations

from .normalization import normalize
from .integrations import run_all
from .risk import assess
from .db import save_investigation


def investigate(value: str, persist: bool = True) -> dict:
    ioc = normalize(value)
    evidence = run_all(ioc)
    evidence.update(shodan_extras(ioc, evidence))
    risk = assess(evidence)
    summary = f"{ioc.type} {ioc.value}: risco {risk['verdict']} ({risk['score']}/100). {risk['disclaimer']}"
    result = {
        "indicator": {"raw": ioc.raw, "value": ioc.value, "type": ioc.type},
        "risk": risk,
        "evidence": evidence,
        "summary": summary,
    }
    if persist:
        result["investigation_id"] = save_investigation(ioc.value, ioc.type, risk["score"], risk["verdict"], summary, evidence)
        result["knowledge"] = _knowledge(result)
    return result


def _knowledge(result: dict) -> dict:
    """Autopopula a base de conhecimento (v2.3.0) sem nunca derrubar a investigação."""
    try:
        from .knowledge.populate import populate_investigation
        out = populate_investigation(result) or {}
        return {"observable_id": out.get("observable_id"), "reports": len(out.get("reports") or []),
                "relationships": len(set(out.get("relationships") or []))}
    except Exception as exc:  # noqa: BLE001 - a investigação já foi salva; a base pode ser reprocessada pela migração
        return {"error": f"{type(exc).__name__}: {str(exc)[:160]}"}


def shodan_extras(ioc, evidence: dict) -> dict:
    """v2.4.0: metadados de exploits públicos (Shodan Exploits API) para CVEs e Honeyscore para IPs.
    Só com a API paga utilizável (chave no cofre, opção ligada, consultas externas ligadas); nunca derruba a análise."""
    from . import shodan_api
    out: dict = {}
    try:
        if not shodan_api.usable():
            return out
    except Exception:  # noqa: BLE001
        return out
    cves: list[str] = []
    if ioc.type == "cve":
        cves = [ioc.value]
    elif ioc.type in ("ipv4", "ipv6"):
        sapi = (evidence.get("shodan_api") or {}).get("data") or {}
        cves = list(sapi.get("vulns") or [])[: shodan_api.exploit_settings()["max_cves_per_run"]] if isinstance(sapi, dict) else []
        try:
            hs = shodan_api.honeyscore(ioc.value)
            out["shodan_honeyscore"] = {"source": "shodan_honeyscore", "status": "ok", "data": hs, "error": None,
                                        "note": "Estimativa do Shodan; não é sinal de malícia"}
        except ValueError:
            pass
        except shodan_api.ShodanError as exc:
            out["shodan_honeyscore"] = {"source": "shodan_honeyscore", "status": "error", "data": None,
                                        "error": shodan_api.redact(exc)[:240], "note": None}
    if cves:
        res = shodan_api.exploits_for_cves(cves)
        with_exploit = {c: r for c, r in res["results"].items() if r.get("available")}
        out["shodan_exploits"] = {"source": "shodan_exploits", "status": "ok" if res["results"] or not res["notes"] else "error",
                                  "data": {"cves": res["results"], "with_exploit": sorted(with_exploit), "notes": res["notes"]},
                                  "error": "; ".join(res["notes"])[:240] if not res["results"] and res["notes"] else None,
                                  "note": "Somente metadados de exploits públicos (fonte, data, link); nunca código"}
    return out
