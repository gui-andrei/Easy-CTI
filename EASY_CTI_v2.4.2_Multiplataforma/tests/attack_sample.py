"""Amostra SINTÉTICA no formato do bundle STIX do MITRE ATT&CK (não é o dataset oficial).

Técnicas e táticas usam IDs e nomes públicos do ATT&CK Enterprise; o grupo, o malware e a ferramenta
são FICTÍCIOS ("Grupo Exemplo", "MalwareExemplo", "FerramentaExemplo") para que os testes não
afirmem nada sobre atores reais. Usada pelos testes e pelo harness de validação.
"""
from __future__ import annotations

import uuid

NS = uuid.UUID("0f0e0d0c-0b0a-4909-8807-060504030201")
TACTICS = [("reconnaissance", "Reconnaissance", "TA0043"), ("resource-development", "Resource Development", "TA0042"),
           ("initial-access", "Initial Access", "TA0001"), ("execution", "Execution", "TA0002"),
           ("persistence", "Persistence", "TA0003"), ("privilege-escalation", "Privilege Escalation", "TA0004"),
           ("defense-evasion", "Defense Evasion", "TA0005"), ("credential-access", "Credential Access", "TA0006"),
           ("discovery", "Discovery", "TA0007"), ("lateral-movement", "Lateral Movement", "TA0008"),
           ("collection", "Collection", "TA0009"), ("command-and-control", "Command and Control", "TA0011"),
           ("exfiltration", "Exfiltration", "TA0010"), ("impact", "Impact", "TA0040")]
TECHNIQUES = [
    ("T1595", "Active Scanning", ["reconnaissance"]), ("T1589", "Gather Victim Identity Information", ["reconnaissance"]),
    ("T1588", "Obtain Capabilities", ["resource-development"]), ("T1583", "Acquire Infrastructure", ["resource-development"]),
    ("T1566", "Phishing", ["initial-access"]), ("T1566.001", "Spearphishing Attachment", ["initial-access"]),
    ("T1190", "Exploit Public-Facing Application", ["initial-access"]), ("T1133", "External Remote Services", ["initial-access", "persistence"]),
    ("T1078", "Valid Accounts", ["initial-access", "persistence", "privilege-escalation", "defense-evasion"]),
    ("T1059", "Command and Scripting Interpreter", ["execution"]), ("T1059.001", "PowerShell", ["execution"]),
    ("T1059.003", "Windows Command Shell", ["execution"]), ("T1047", "Windows Management Instrumentation", ["execution"]),
    ("T1053", "Scheduled Task/Job", ["execution", "persistence", "privilege-escalation"]),
    ("T1547", "Boot or Logon Autostart Execution", ["persistence", "privilege-escalation"]),
    ("T1068", "Exploitation for Privilege Escalation", ["privilege-escalation"]),
    ("T1055", "Process Injection", ["privilege-escalation", "defense-evasion"]),
    ("T1027", "Obfuscated Files or Information", ["defense-evasion"]), ("T1562", "Impair Defenses", ["defense-evasion"]),
    ("T1562.001", "Disable or Modify Tools", ["defense-evasion"]), ("T1070", "Indicator Removal", ["defense-evasion"]),
    ("T1003", "OS Credential Dumping", ["credential-access"]), ("T1003.001", "LSASS Memory", ["credential-access"]),
    ("T1110", "Brute Force", ["credential-access"]), ("T1082", "System Information Discovery", ["discovery"]),
    ("T1083", "File and Directory Discovery", ["discovery"]), ("T1018", "Remote System Discovery", ["discovery"]),
    ("T1057", "Process Discovery", ["discovery"]), ("T1021", "Remote Services", ["lateral-movement"]),
    ("T1021.001", "Remote Desktop Protocol", ["lateral-movement"]), ("T1570", "Lateral Tool Transfer", ["lateral-movement"]),
    ("T1005", "Data from Local System", ["collection"]), ("T1560", "Archive Collected Data", ["collection"]),
    ("T1071", "Application Layer Protocol", ["command-and-control"]), ("T1105", "Ingress Tool Transfer", ["command-and-control"]),
    ("T1219", "Remote Access Tools", ["command-and-control"]), ("T1041", "Exfiltration Over C2 Channel", ["exfiltration"]),
    ("T1567", "Exfiltration Over Web Service", ["exfiltration"]), ("T1486", "Data Encrypted for Impact", ["impact"]),
    ("T1490", "Inhibit System Recovery", ["impact"]), ("T1489", "Service Stop", ["impact"]), ("T1485", "Data Destruction", ["impact"]),
]
TS = "2024-01-01T00:00:00.000Z"
MITRE = "identity--c78cb6e5-0c4b-4611-8297-d1b8b55e40b5"


def sid(t: str, key: str) -> str:
    return f"{t}--{uuid.uuid5(NS, t + key)}"


def _base(t: str, key: str, name: str, ext: str | None = None, **kw) -> dict:
    o = {"type": t, "spec_version": "2.1", "id": sid(t, key), "created": TS, "modified": TS, "name": name,
         "created_by_ref": MITRE, **kw}
    if ext:
        o["external_references"] = [{"source_name": "mitre-attack", "external_id": ext,
                                     "url": f"https://attack.mitre.org/{ext}"}]
    return o


def build_bundle(extra_groups: list[tuple[str, list[str], list[str]]] | None = None) -> dict:
    objs: list[dict] = []
    tactic_ids = []
    for short, name, ext in TACTICS:
        t = _base("x-mitre-tactic", short, name, ext, x_mitre_shortname=short)
        tactic_ids.append(t["id"])
        objs.append(t)
    objs.append({"type": "x-mitre-matrix", "spec_version": "2.1", "id": sid("x-mitre-matrix", "enterprise"), "created": TS,
                 "modified": TS, "name": "Enterprise ATT&CK", "tactic_refs": tactic_ids})
    objs.append({"type": "x-mitre-collection", "spec_version": "2.1", "id": sid("x-mitre-collection", "c"), "created": TS,
                 "modified": TS, "name": "Enterprise ATT&CK (amostra sintética)", "x_mitre_version": "16.1-sintetico"})
    ap = {}
    for ext, name, phases in TECHNIQUES:
        o = _base("attack-pattern", ext, name, ext, x_mitre_is_subtechnique="." in ext,
                  kill_chain_phases=[{"kill_chain_name": "mitre-attack", "phase_name": p} for p in phases])
        ap[ext] = o["id"]
        objs.append(o)
    objs.append(_base("attack-pattern", "TREV", "Técnica revogada", "T9999", revoked=True,
                      kill_chain_phases=[{"kill_chain_name": "mitre-attack", "phase_name": "impact"}]))
    objs.append(_base("attack-pattern", "TDEP", "Técnica obsoleta", "T9998", x_mitre_deprecated=True,
                      kill_chain_phases=[{"kill_chain_name": "mitre-attack", "phase_name": "impact"}]))
    grp = _base("intrusion-set", "grupo-exemplo", "Grupo Exemplo", "G9001", aliases=["Grupo Exemplo", "Exemplo Team"],
                description="Grupo FICTÍCIO usado apenas em testes.")
    mal = _base("malware", "malwareexemplo", "MalwareExemplo", "S9001", is_family=True, x_mitre_aliases=["MalwareExemplo", "ExemploLocker"])
    tool = _base("tool", "ferramentaexemplo", "FerramentaExemplo", "S9002")
    objs += [grp, mal, tool]

    def uses(src: str, tgt: str) -> None:
        objs.append({"type": "relationship", "spec_version": "2.1", "id": sid("relationship", src + tgt), "created": TS,
                     "modified": TS, "relationship_type": "uses", "source_ref": src, "target_ref": tgt, "created_by_ref": MITRE})
    uses(grp["id"], mal["id"])
    uses(grp["id"], tool["id"])
    for t in ("T1566.001", "T1078", "T1021.001", "T1567"):
        uses(grp["id"], ap[t])
    for t in ("T1486", "T1490", "T1059.001", "T1027", "T1562.001"):
        uses(mal["id"], ap[t])
    uses(tool["id"], ap["T1003.001"])
    for name, mal_names, techs in extra_groups or []:
        g = _base("intrusion-set", name, name, None, aliases=[name])
        objs.append(g)
        for t in techs:
            uses(g["id"], ap[t])
    return {"type": "bundle", "id": sid("bundle", "amostra"), "objects": objs}
