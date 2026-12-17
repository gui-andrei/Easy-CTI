from __future__ import annotations
from typing import Any


def _get(data: dict[str, Any], path: list[str], default=0):
    cur: Any = data
    for key in path:
        if not isinstance(cur, dict):
            return default
        cur = cur.get(key)
    return cur if cur is not None else default


def assess(evidence: dict[str, Any]) -> dict[str, Any]:
    score = 0
    reasons: list[str] = []
    vt = evidence.get("virustotal", {}).get("data", {})
    attrs = _get(vt, ["data", "attributes"], {})
    malicious = int(_get(attrs, ["last_analysis_stats", "malicious"], 0) or 0)
    suspicious = int(_get(attrs, ["last_analysis_stats", "suspicious"], 0) or 0)
    if malicious:
        score += min(45, malicious * 5); reasons.append(f"VirusTotal: {malicious} detecções maliciosas")
    if suspicious:
        score += min(15, suspicious * 3); reasons.append(f"VirusTotal: {suspicious} detecções suspeitas")
    abuse = evidence.get("abuseipdb", {}).get("data", {})
    abuse_score = int(_get(abuse, ["data", "abuseConfidenceScore"], 0) or 0)
    if abuse_score:
        score += min(30, round(abuse_score * 0.3)); reasons.append(f"AbuseIPDB: confiança {abuse_score}%")
    otx = evidence.get("otx", {}).get("data", {})
    pulses = int(_get(otx, ["pulse_info", "count"], 0) or 0)
    if pulses:
        score += min(20, pulses * 2); reasons.append(f"OTX: {pulses} pulses associados")
    shodan = evidence.get("shodan_internetdb", {}).get("data", {})
    vulns = shodan.get("vulns", []) if isinstance(shodan, dict) else []
    sapi = evidence.get("shodan_api", {}).get("data", {}) if evidence.get("shodan_api", {}).get("status") == "ok" else {}
    api_vulns = sapi.get("vulns", []) if isinstance(sapi, dict) else []
    if api_vulns:
        score += min(25, len(api_vulns) * 3); reasons.append(f"Shodan (API): {len(api_vulns)} CVEs indexadas — validar no ativo (nunca confirmadas)")
    elif vulns:
        score += min(25, len(vulns) * 3); reasons.append(f"InternetDB: {len(vulns)} CVEs associadas publicamente")
    hybrid = evidence.get("hybrid_analysis", {}).get("data")
    reports = hybrid if isinstance(hybrid, list) else (hybrid or {}).get("reports", []) if isinstance(hybrid, dict) else []
    reports = [r for r in reports if isinstance(r, dict)]
    if reports:
        threat = max(int(r.get("threat_score") or 0) for r in reports)
        verdicts = {str(r.get("verdict") or "").lower() for r in reports}
        if "malicious" in verdicts:
            score += 40; reasons.append(f"Hybrid Analysis: veredito malicioso (threat score {threat}/100)")
        elif "suspicious" in verdicts:
            score += 20; reasons.append(f"Hybrid Analysis: veredito suspeito (threat score {threat}/100)")
        elif threat:
            score += min(20, round(threat * 0.2)); reasons.append(f"Hybrid Analysis: threat score {threat}/100")
    bazaar = evidence.get("malwarebazaar", {}).get("data", {})
    if isinstance(bazaar, dict) and bazaar.get("found"):
        sample = (bazaar.get("samples") or [{}])[0]
        family = sample.get("signature") or "família não informada"
        score += 70; reasons.append(f"MalwareBazaar: amostra de malware conhecida ({family})")
        if sample.get("yara_rules"):
            reasons.append(f"MalwareBazaar: {len(sample['yara_rules'])} regra(s) YARA correspondente(s)")
        flagged = [v["vendor"] for v in sample.get("vendor_intel") or [] if v.get("verdict") or v.get("family")]
        if flagged:
            reasons.append("MalwareBazaar: inteligência de " + ", ".join(sorted(set(flagged))[:6]))
    tf = evidence.get("threatfox", {}).get("data") or {}
    if isinstance(tf, dict) and tf.get("found"):
        iocs = tf.get("iocs") or []
        fams = sorted({i.get("malware") for i in iocs if i.get("malware")})
        score += 50; reasons.append(f"ThreatFox: IOC associado a malware ({', '.join(fams[:3]) or 'família não informada'})")
    uh = evidence.get("urlhaus", {}).get("data") or {}
    if isinstance(uh, dict) and uh.get("found"):
        if uh.get("kind") == "payload":
            score += 30; reasons.append(f"URLhaus: arquivo distribuído por {uh.get('url_count', 0)} URL(s) maliciosa(s)")
        elif uh.get("online"):
            score += 45; reasons.append(f"URLhaus: distribuindo malware agora ({uh['online']} URL(s) online)")
        else:
            score += 25; reasons.append(f"URLhaus: histórico de distribuição de malware ({uh.get('url_count', 0)} URL(s))")
    fd = evidence.get("feodo_tracker", {}).get("data") or {}
    if isinstance(fd, dict) and fd.get("found"):
        score += 60; reasons.append(f"Feodo Tracker: servidor de comando e controle ({fd.get('malware') or 'botnet'}, status {fd.get('status') or '?'})")
    ds = evidence.get("dshield", {}).get("data") or {}
    if isinstance(ds, dict) and (ds.get("attacks") or ds.get("count")):
        score += min(20, 5 + (ds.get("attacks") or 0) // 10); reasons.append(f"DShield: {ds.get('count') or 0} registros de ataque contra {ds.get('attacks') or 0} alvos")
    cn = evidence.get("cve_now", {}).get("data") or {}
    if isinstance(cn, dict) and cn.get("kev"):
        score += 40; reasons.append("cve.now: CVE explorada ativamente (CISA KEV)")
    if isinstance(cn, dict) and (cn.get("epss") or 0) >= 0.1:
        score += 15; reasons.append(f"cve.now: EPSS {cn['epss']:.0%}")
    sx = evidence.get("shodan_exploits", {}).get("data") or {}
    if isinstance(sx, dict) and sx.get("with_exploit"):
        cves = sx["with_exploit"]
        srcs = sorted({s for c in cves for s in (sx.get("cves", {}).get(c, {}).get("sources") or [])})
        if evidence.get("nvd", {}).get("status") not in (None, "not_applicable"):  # o próprio IOC é a CVE
            score += 10
        reasons.append(f"Exploit público disponível para {', '.join(cves[:5])} (metadados do Shodan Exploits: {', '.join(srcs) or 'fonte não informada'})"
                       " — aumenta a urgência de correção; não indica exploração neste ambiente")
    hs = evidence.get("shodan_honeyscore", {}).get("data") or {}
    if isinstance(hs, dict) and hs.get("score") is not None:
        if hs.get("possible_honeypot"):
            reasons.append(f"Shodan Honeyscore {hs['score']:.2f} (≥ {hs['threshold']:.2f}): possível honeypot — não confirmado e não é "
                           "sinal de malícia; banners/portas deste IP podem ser iscas")
        else:
            reasons.append(f"Shodan Honeyscore {hs['score']:.2f}: sem indício de honeypot (estimativa)")
    score = min(100, score)
    verdict = "alto" if score >= 70 else "médio" if score >= 35 else "baixo"
    return {"score": score, "verdict": verdict, "reasons": reasons or ["Nenhum sinal de risco nas fontes consultadas"], "disclaimer": "Classificação para triagem; não confirma comprometimento."}
