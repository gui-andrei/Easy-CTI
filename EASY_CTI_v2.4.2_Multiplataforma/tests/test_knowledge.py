"""Base de conhecimento STIX 2.1 (v2.3.0): ids, validação, migração, autopopulação, proveniência, grafo e matriz.

O ATT&CK usado aqui é a AMOSTRA SINTÉTICA de tests/attack_sample.py (ator/malware fictícios)."""
import json
import uuid

import pytest
from fastapi.testclient import TestClient

from cti import db
from cti.api import app
from cti.knowledge import attack, graph, stix
from cti.knowledge.migrate import migrate
from cti.knowledge.populate import from_investigation, record_sightings
from cti.knowledge.store import kb
from tests.attack_sample import build_bundle

SHA = "a" * 64
MD5 = "b" * 32


def evidence(otx=True, tf_tags=("Grupo Exemplo",)):
    ev = {
        "malwarebazaar": {"status": "ok", "data": {"samples": [{"signature": "MalwareExemplo", "sha256_hash": SHA, "md5_hash": MD5,
                                                                "first_seen": "2026-12-01 10:00:00",
                                                                "link": "https://bazaar.abuse.ch/sample/aaa/"}]}},
        "hybrid_analysis": {"status": "ok", "data": [{"vx_family": "ExemploLocker", "verdict": "malicious"}]},
        "threatfox": {"status": "ok", "data": {"iocs": [{"malware": "MalwareExemplo", "confidence": 90, "tags": list(tf_tags)}]}},
        "virustotal": {"status": "ok", "data": {"data": {"attributes": {"popular_threat_classification":
                                                                       {"suggested_threat_label": "trojan.outrafamilia"}}}}},
        "urlhaus": {"status": "not_configured"},
    }
    if otx:
        ev["otx"] = {"status": "ok", "data": {"pulse_info": {"pulses": [
            {"id": "0123456789abcdef01234567", "name": "Campanha fictícia", "adversary": "Grupo Exemplo",
             "attack_ids": [{"id": "T1059.001", "name": "PowerShell"}], "tags": ["OutroAtor"]},
            {"id": "fedcba9876543210fedcba98", "name": "Pulse só com tags", "tags": ["APT-Qualquer"]}]}}}
    return ev


def investigate_sample(ev=None):
    ev = ev or evidence()
    iid = db.save_investigation(SHA, "sha256", 80, "alto", "resumo", ev)
    with kb() as s:
        return iid, from_investigation(s, iid, "2026-12-15T10:00:00+00:00", "sha256", SHA, ev)


# ----------------------------------------------------------------------------- ids e validação
def test_sco_ids_follow_stix_uuidv5_and_are_deterministic():
    ns = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
    canon = '{"value":"203.0.113.10"}'
    assert stix.sco_id("ipv4-addr", {"value": "203.0.113.10"}) == f"ipv4-addr--{uuid.uuid5(ns, canon)}"
    assert stix.sco_id("domain-name", {"value": "exemplo.com"}) == stix.sco_id("domain-name", {"value": "exemplo.com"})
    # file: escolhe um único hash na ordem MD5 > SHA-1 > SHA-256 (como a biblioteca stix2)
    both = stix.sco_id("file", {"hashes": {"SHA-256": SHA, "MD5": MD5}})
    assert both == f"file--{uuid.uuid5(ns, json.dumps({'hashes': {'MD5': MD5}}, separators=(',', ':')))}"
    assert stix.sco_id("file", {"hashes": {"SHA-256": SHA}}) != both
    assert stix.stable_id("malware", "LockBit") == stix.stable_id("malware", "  lockbit ")
    with pytest.raises(ValueError):
        stix.sco_id("file", {})


def test_same_ioc_twice_keeps_same_observable_id():
    _, a = investigate_sample()
    _, b = investigate_sample()
    assert a["observable_id"] == b["observable_id"]
    with kb() as s:
        assert s.c.execute("SELECT COUNT(*) FROM kb_objects WHERE type='file'").fetchone()[0] == 1
        obs = s.get_raw(a["observable_id"])
    assert obs["hashes"] == {"SHA-256": SHA, "MD5": MD5}
    assert graph.search(MD5)["exact"] == a["observable_id"]  # busca por qualquer hash conhecido


def test_validator_accepts_valid_and_rejects_broken_objects():
    ok = {"type": "malware", "spec_version": "2.1", "id": stix.stable_id("malware", "x"), "created": stix.now(),
          "modified": stix.now(), "name": "X", "is_family": True, "confidence": 50,
          "object_marking_refs": [stix.TLP["TLP:AMBER"]]}
    assert stix.validate_object(ok) == []
    assert any("is_family" in e for e in stix.validate_object({**ok, "is_family": None}))
    assert any("confidence" in e for e in stix.validate_object({**ok, "confidence": 101}))
    assert any("prefixo" in e for e in stix.validate_object({**ok, "id": ok["id"].replace("malware", "tool")}))
    assert any("spec_version" in e for e in stix.validate_object({**ok, "spec_version": "2.0"}))
    sco = {"type": "ipv4-addr", "spec_version": "2.1", "id": stix.sco_id("ipv4-addr", {"value": "203.0.113.1"}), "value": "203.0.113.9"}
    assert any("UUIDv5" in e for e in stix.validate_object(sco))
    sighting = {"type": "sighting", "spec_version": "2.1", "id": stix.stable_id("sighting", "a"), "created": stix.now(),
                "modified": stix.now(), "sighting_of_ref": sco["id"]}
    assert any("SDO" in e for e in stix.validate_object(sighting))
    assert stix.validate_bundle({"type": "bundle", "id": "bundle--" + str(uuid.uuid4()), "objects": [ok]}) == [
        f"{ok['id']}: referência {stix.TLP['TLP:AMBER']} ausente do bundle"]


def test_tlp_markings_and_default_amber(monkeypatch):
    assert stix.TLP["TLP:AMBER+STRICT"] == "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003"
    assert stix.validate_object(stix.marking_definition("TLP:CLEAR")) == []
    _, r = investigate_sample()
    with kb() as s:
        assert s.get_raw(r["observable_id"])["object_marking_refs"] == [stix.TLP["TLP:AMBER"]]
    monkeypatch.setenv("CTI_KB_DEFAULT_TLP", "TLP:RED")
    with kb() as s:
        oid = s.observable("ipv4", "203.0.113.77")
        assert s.get_raw(oid)["object_marking_refs"] == [stix.TLP["TLP:RED"]]


# ----------------------------------------------------------------------------- autopopulação
def test_autopopulation_only_creates_explicit_links():
    attack.import_bundle(build_bundle())
    _, r = investigate_sample()
    n = graph.neighbors(r["observable_id"], include_reference=False)
    names = {x["id"]: x["name"] for x in n["nodes"]}
    links = sorted((e["label"], names[e["target"]]) for e in n["edges"])
    assert links == [("indicates", "Grupo Exemplo"), ("indicates", "MalwareExemplo"), ("indicates", "PowerShell")]
    with kb() as s:
        all_names = {r[0] for r in s.c.execute("SELECT name FROM kb_objects")}
    # tags do ThreatFox/OTX e rótulo do VirusTotal nunca viram objetos ou relações
    assert not {"OutroAtor", "APT-Qualquer", "trojan.outrafamilia"} & all_names
    # família reaproveita o objeto do ATT&CK pelo nome/alias (MalwareExemplo e o alias ExemploLocker)
    with kb() as s:
        assert s.c.execute("SELECT COUNT(*) FROM kb_objects WHERE type='malware'").fetchone()[0] == 1
        assert s.c.execute("SELECT COUNT(*) FROM kb_objects WHERE type='intrusion-set'").fetchone()[0] == 1


def test_no_evidence_no_links_and_cve_becomes_vulnerability():
    iid = db.save_investigation("203.0.113.5", "ipv4", 5, "baixo", "x", {"abuseipdb": {"status": "ok", "data": {}}})
    with kb() as s:
        r = from_investigation(s, iid, None, "ipv4", "203.0.113.5", {"abuseipdb": {"status": "ok", "data": {}}})
        c = from_investigation(s, 99, None, "cve", "CVE-2024-3400", {})
    assert graph.neighbors(r["observable_id"])["edges"] == []
    assert graph.get_object(c["observable_id"])["type"] == "vulnerability"


def test_confidence_status_rules():
    attack.import_bundle(build_bundle())  # alias ExemploLocker → MalwareExemplo vem do ATT&CK
    _, r = investigate_sample()
    n = graph.neighbors(r["observable_id"])
    by = {x["name"]: x for x in n["nodes"]}
    status = {by_name: e["status"] for e in n["edges"] for by_name, node in by.items() if node["id"] == e["target"]}
    assert status["MalwareExemplo"] == "confirmado"      # abuse.ch + Hybrid Analysis (grupos independentes)
    assert status["Grupo Exemplo"] == "não verificado"   # OTX, confiança 40
    # duas fontes do MESMO grupo (MalwareBazaar e ThreatFox, ambas abuse.ch) não confirmam
    ev = evidence(otx=False)
    ev.pop("hybrid_analysis")
    iid = db.save_investigation("c" * 64, "sha256", 50, "médio", "x", ev)
    with kb() as s:
        r2 = from_investigation(s, iid, None, "sha256", "c" * 64, ev)
    e = graph.neighbors(r2["observable_id"])["edges"][0]
    assert e["status"] == "suspeito"


# ----------------------------------------------------------------------------- proveniência
def test_every_object_and_relationship_has_a_report():
    attack.import_bundle(build_bundle())
    investigate_sample()
    record_sightings([{"indicator": {"type": "sha256", "value": SHA}, "field": "hash", "source": "crowdstrike"}])
    with kb() as s:
        orphans = s.c.execute("SELECT id FROM kb_objects WHERE type NOT IN ('report','identity') AND id NOT IN "
                              "(SELECT ref_id FROM kb_report_refs)").fetchall()
        orphan_rels = s.c.execute("SELECT id FROM kb_relationships WHERE id NOT IN (SELECT ref_id FROM kb_report_refs)").fetchall()
    assert orphans == [] and orphan_rels == []


def test_provenance_lists_sources_dates_and_confidence():
    attack.import_bundle(build_bundle())
    _, r = investigate_sample()
    edge = next(e for e in graph.neighbors(r["observable_id"])["edges"]
                if graph.get_object(e["target"])["name"] == "MalwareExemplo")
    p = graph.provenance(edge["id"])
    assert p["kind"] == "relação" and p["status"] == "confirmado"
    assert {"abuse.ch", "hybrid_analysis"} <= set(p["independent_sources"])
    assert all(x["published"] and x["confidence"] is not None for x in p["sources"])
    assert any("signature = MalwareExemplo" in x["evidence"] for x in p["sources"])
    assert any(ref["url"].startswith("https://bazaar.abuse.ch/") for x in p["sources"] for ref in x["external_references"])
    po = graph.provenance(r["observable_id"])
    assert po["kind"] == "objeto" and any(x["report"].startswith("Investigação #") for x in po["sources"])
    with pytest.raises(LookupError):
        graph.provenance(stix.stable_id("malware", "inexistente"))


def test_sightings_from_correlation_are_valid_stix():
    out = record_sightings([{"indicator": {"type": "ipv4", "value": "203.0.113.50"}, "field": "src_ip", "source": "wazuh"},
                            {"indicator": {"type": "ipv4", "value": "203.0.113.50"}, "field": "dst_ip", "source": "wazuh"}])
    assert out["sightings"] == 1
    b = graph.bundle(out["ids"])
    assert stix.validate_bundle(b) == []
    sight = next(o for o in b["objects"] if o["type"] == "sighting")
    assert sight["count"] == 2 and sight["sighting_of_ref"].startswith("indicator--")
    assert any(o["type"] == "identity" and "wazuh" in o["name"] for o in b["objects"])


# ----------------------------------------------------------------------------- migração
def test_migration_is_idempotent_and_lossless(tmp_path):
    rows = [(SHA, "sha256", evidence()), ("203.0.113.9", "ipv4", {}), ("CVE-2024-3400", "cve", {}),
            ("exemplo-malicioso.com", "domain", {"urlhaus": {"status": "ok", "data": {"found": True, "signature": "MalwareExemplo"}}})]
    for v, t, ev in rows:
        db.save_investigation(v, t, 10, "baixo", "legado", ev)
    with db.connection() as c:
        before = [dict(r) for r in c.execute("SELECT * FROM investigations ORDER BY id")]
    first = migrate()
    assert first["processed"] == 4 and first["errors"] == []
    snap = graph.stats()
    second = migrate()
    assert second["processed"] == 0
    full = migrate(full=True)
    assert full["processed"] == 4
    again = graph.stats()
    assert (snap["objects"], snap["relationships"], snap["reports"]) == (again["objects"], again["relationships"], again["reports"])
    with db.connection() as c:
        after = [dict(r) for r in c.execute("SELECT * FROM investigations ORDER BY id")]
    assert before == after  # histórico intacto
    assert graph.search("exemplo-malicioso.com")["exact"]
    db.save_investigation("203.0.113.10", "ipv4", 10, "baixo", "nova", {})
    assert migrate()["processed"] == 1  # incremental


def test_legacy_database_gets_kb_tables_without_losing_data(tmp_path, monkeypatch):
    import sqlite3
    path = tmp_path / "legado.db"
    with sqlite3.connect(path) as c:
        c.executescript(db.SCHEMA)
        c.execute("INSERT INTO investigations(created_at,indicator,indicator_type,score,verdict,summary,evidence_json) "
                  "VALUES ('2025-01-01T00:00:00+00:00','198.51.100.7','ipv4',30,'médio','antigo','{}')")
        c.execute("CREATE TABLE ug_items(id TEXT, term TEXT, source TEXT, first_seen TEXT, severity TEXT, data_json TEXT)")
    monkeypatch.setenv("CTI_DB_PATH", str(path))
    assert migrate()["processed"] == 1
    with sqlite3.connect(path) as c:
        assert c.execute("SELECT summary FROM investigations").fetchone()[0] == "antigo"
        assert c.execute("SELECT COUNT(*) FROM kb_objects WHERE type='ipv4-addr'").fetchone()[0] == 1


# ----------------------------------------------------------------------------- grafo, bundle e matriz
def test_bundle_export_is_valid_stix21():
    attack.import_bundle(build_bundle())
    _, r = investigate_sample()
    view = graph.neighbors(r["observable_id"])
    ids = [n["id"] for n in view["nodes"]] + [e["id"] for e in view["edges"]]
    b = graph.bundle(ids)
    assert stix.validate_bundle(b) == []
    types = {o["type"] for o in b["objects"]}
    assert {"file", "malware", "intrusion-set", "relationship", "report", "identity", "marking-definition"} <= types
    assert all(rep["object_refs"] for rep in b["objects"] if rep["type"] == "report")


def test_attack_import_skips_revoked_and_is_idempotent():
    a = attack.import_bundle(build_bundle())
    b = attack.import_bundle(build_bundle())
    assert a["objects"] == b["objects"] and a["objects"]["attack-pattern"] == 42
    assert graph.search("T9999")["count"] == 0 and graph.search("T9998")["count"] == 0
    g = graph.search("G9001")["exact"]
    assert graph.get_object(g)["status"] == "referência MITRE"


def test_matrix_direct_vs_via_actor_and_malware():
    attack.import_bundle(build_bundle())
    investigate_sample()
    m = graph.matrix(ioc=SHA)
    ev = {h["technique"]: h["evidence"] for h in m["highlighted"]}
    assert ev["T1059.001"] == "direta"                       # OTX attack_ids no próprio IOC
    assert ev["T1486"] == "via ator/malware"                 # IOC → MalwareExemplo → uses
    assert ev["T1566.001"] == "via ator/malware"             # IOC → Grupo Exemplo → uses
    assert ev["T1003.001"] == "via ator/malware"             # Grupo → FerramentaExemplo → uses
    assert len(m["columns"]) == 14 and m["columns"][0]["shortname"] == "reconnaissance"
    impact = next(c for c in m["columns"] if c["shortname"] == "impact")
    cell = next(t for t in impact["techniques"] if t["id"] == "T1486")
    assert cell["evidence"] == "via ator/malware"
    execution = next(c for c in m["columns"] if c["shortname"] == "execution")
    parent = next(t for t in execution["techniques"] if t["id"] == "T1059")
    assert parent["evidence"] == "direta" and any(s["id"] == "T1059.001" and s["evidence"] == "direta" for s in parent["subtechniques"])
    # sem IOC: a partir do ator, as técnicas dele são diretas e as do malware/ferramenta são via
    g = graph.matrix(object_id=graph.search("Grupo Exemplo")["exact"], only_highlighted=True)
    gev = {h["technique"]: h["evidence"] for h in g["highlighted"]}
    assert gev["T1566.001"] == "direta" and gev["T1486"] == "via ator/malware"
    with pytest.raises(LookupError):
        graph.matrix(ioc="203.0.113.250")


def test_navigator_layer_export():
    attack.import_bundle(build_bundle())
    investigate_sample()
    layer = graph.navigator_layer(graph.matrix(ioc=SHA, only_highlighted=True))
    assert layer["domain"] == "enterprise-attack" and layer["versions"]["layer"] == "4.5"
    t = {(x["techniqueID"], x.get("tactic")): x for x in layer["techniques"]}
    assert t[("T1059.001", "execution")]["score"] == 100 and t[("T1059.001", "execution")]["color"] == "#e4572e"
    assert t[("T1486", "impact")]["score"] == 50
    assert all({"techniqueID", "score", "color", "comment", "enabled"} <= set(x) for x in layer["techniques"])
    assert json.loads(json.dumps(layer)) == layer


# ----------------------------------------------------------------------------- API
def test_knowledge_api_status_codes(monkeypatch):
    with TestClient(app) as client:
        assert client.get("/api/knowledge/stats").status_code == 200
        assert client.get("/api/knowledge/objects", params={"q": "nada"}).json()["count"] == 0
        assert client.get("/api/knowledge/objects/nao-e-um-id").status_code == 422
        assert client.get("/api/knowledge/objects/" + stix.stable_id("malware", "x")).status_code == 404
        assert client.get("/api/knowledge/matrix").status_code == 422
        assert client.get("/api/knowledge/matrix", params={"ioc": "203.0.113.1"}).status_code == 404
        assert client.post("/api/knowledge/bundle", json={"ids": []}).status_code == 422
        # importação do ATT&CK sem rede e sem cache: 409 (consultas externas desativadas)
        assert client.post("/api/knowledge/attack/import", json={"use_cache": True}).status_code == 409
        attack.cache_path().parent.mkdir(parents=True, exist_ok=True)
        attack.cache_path().write_text(json.dumps(build_bundle()), encoding="utf-8")
        r = client.post("/api/knowledge/attack/import", json={"use_cache": True})
        assert r.status_code == 200 and r.json()["objects"]["attack-pattern"] == 42
        investigate_sample()
        obs = client.get("/api/knowledge/objects", params={"q": SHA}).json()["exact"]
        nb = client.get(f"/api/knowledge/objects/{obs}/neighbors").json()
        assert len(nb["edges"]) == 3 and all("status" in e for e in nb["edges"])
        assert client.get(f"/api/knowledge/provenance/{nb['edges'][0]['id']}").status_code == 200
        assert client.get("/api/knowledge/reports").json()["reports"]
        b = client.post("/api/knowledge/bundle", json={"ids": [obs] + [e["id"] for e in nb["edges"]]}).json()
        assert stix.validate_bundle(b) == []
        assert stix.validate_bundle(client.get(f"/api/knowledge/bundle/{obs}").json()) == []
        assert client.get("/api/knowledge/matrix", params={"ioc": SHA, "only_highlighted": True}).json()["summary"]["direta"] == 1
        assert client.get("/api/knowledge/matrix/navigator", params={"ioc": SHA}).json()["domain"] == "enterprise-attack"
        assert client.get("/api/knowledge/relationships", params={"source": obs}).json()["relationships"]
        assert client.post("/api/knowledge/migrate", json={"full": False}).status_code == 200


def test_investigate_and_correlate_feed_the_graph(monkeypatch):
    from cti import investigation
    monkeypatch.setattr(investigation, "run_all", lambda ioc: evidence(otx=False))
    with TestClient(app) as client:
        r = client.post("/api/ioc/analyze", json={"indicator": SHA}).json()
        # sem o ATT&CK importado, "ExemploLocker" (Hybrid Analysis) não é unificado com "MalwareExemplo": 2 famílias
        assert r["knowledge"]["observable_id"].startswith("file--") and r["knowledge"]["relationships"] == 2
        c = client.post("/api/correlate", json={"indicators": [SHA], "events": [{"source": "crowdstrike", "sha256": SHA}]}).json()
        assert c["count"] == 1 and c["knowledge"]["sightings"] == 1
        nb = client.get(f"/api/knowledge/objects/{r['knowledge']['observable_id']}/neighbors").json()
        assert any(e["type"] == "sighting" and e["label"] == "avistado em" for e in nb["edges"])


def test_storage_backend_interface(monkeypatch):
    import os
    from cti.storage import KnowledgeRepository, backend
    assert backend().name == (os.getenv("CTI_STORAGE_BACKEND") or "sqlite")
    with kb() as s:
        assert isinstance(s, KnowledgeRepository)
    # v2.4.0: elasticsearch e opensearch implementados pelo mesmo contrato (antes eram nomes reservados)
    for name in ("opensearch", "elasticsearch"):
        monkeypatch.setenv("CTI_STORAGE_BACKEND", name)
        assert backend().name == name and hasattr(backend(), "hook")
    monkeypatch.setenv("CTI_STORAGE_BACKEND", "postgres")
    with pytest.raises(RuntimeError, match="desconhecido"):
        backend()


def test_bazaar_sample_hashes_only_merge_when_they_match_the_ioc():
    ev = evidence(otx=False)
    iid = db.save_investigation("c" * 64, "sha256", 50, "médio", "x", ev)  # amostra do MalwareBazaar é de OUTRO hash
    with kb() as s:
        other = from_investigation(s, iid, None, "sha256", "c" * 64, ev)
    _, mine = investigate_sample()
    assert other["observable_id"] != mine["observable_id"]
