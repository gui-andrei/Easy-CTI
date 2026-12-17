from cti.risk import assess
from cti.ai.agent import local_answer, _sanitize
from cti import db

def test_risk_low(): assert assess({})["verdict"]=="baixo"
def test_risk_high():
    ev={"virustotal":{"data":{"data":{"attributes":{"last_analysis_stats":{"malicious":10,"suspicious":2}}}}},"abuseipdb":{"data":{"data":{"abuseConfidenceScore":100}}}}
    result=assess(ev); assert result["verdict"]=="alto" and result["score"]<=100

def test_agent_without_context(): assert "sem investigação" in local_answer("oi",None).lower()
def test_agent_disclaimer():
    ident=db.save_investigation("example.com","domain",80,"alto","triagem",{})
    answer=local_answer("avaliar",db.get_investigation(ident))
    assert "não prova comprometimento" in answer

def test_sanitize_secrets(): assert _sanitize({"api_key":"abc","nested":{"token":"def"}})=={"api_key":"[REDACTED]","nested":{"token":"[REDACTED]"}}

def test_risk_malwarebazaar_known_sample_is_high():
    ev={"malwarebazaar":{"status":"ok","data":{"found":True,"samples":[{"signature":"AgentTesla"}]}}}
    r=assess(ev); assert r["verdict"]=="alto" and any("AgentTesla" in x for x in r["reasons"])

def test_risk_malwarebazaar_not_found_adds_nothing():
    assert assess({"malwarebazaar":{"status":"ok","data":{"found":False}}})["score"]==0

def test_risk_hybrid_malicious():
    r=assess({"hybrid_analysis":{"status":"ok","data":[{"verdict":"malicious","threat_score":100}]}})
    assert r["score"]==40 and "Hybrid Analysis" in r["reasons"][0]

def test_risk_hybrid_and_bazaar_capped():
    ev={"hybrid_analysis":{"data":{"reports":[{"verdict":"malicious","threat_score":90}]}},
        "malwarebazaar":{"data":{"found":True,"samples":[{}]}}}
    assert assess(ev)["score"]==100

def test_risk_bazaar_yara_and_vendors_in_reasons():
    ev={"malwarebazaar":{"data":{"found":True,"samples":[{"signature":"Emotet","yara_rules":[{"rule_name":"x"}],
        "vendor_intel":[{"vendor":"ANY.RUN","verdict":"Malicious"}]}]}}}
    reasons=assess(ev)["reasons"]
    assert any("YARA" in r for r in reasons) and any("ANY.RUN" in r for r in reasons)
