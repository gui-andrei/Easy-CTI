"""Inferência explicável e decaimento de IOCs (v2.4.0, etapa 2).

Cobre: regra IOC → grupo via malware (confiança menor, "inferido", nunca "confirmado", tracejado), proveniência com a
regra e as arestas de origem, relação explícita vence, idempotência e retração, liga/desliga por regra (admin),
sem encadeamento de inferências, setor/país pelas vítimas alegadas (mínimo de vítimas), decaimento por tipo (meia-vida),
valid_until, vencidos fora do feed/bundle, revalorização ao ser avistado de novo, configuração, rotas e contrato do dashboard."""
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cti.api import app
from cti.knowledge import decay, graph, inference, stix
from cti.knowledge.store import kb

SHA = "ab12" * 16
ROOT = Path(__file__).resolve().parents[1]


def _iso(days=0):
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")


def _base(two_sources=True):
    with kb() as s:
        obs = s.observable("sha256", SHA, origin="teste")
        mal = s.named("malware", "MalwareExemplo", "teste", None, 70)
        grp = s.named("intrusion-set", "Grupo Exemplo", "teste", None, 80)
        r1 = s.report(("teste", "otx"), "Pulso OTX (ilustrativo)", "otx", confidence=70)
        r2 = s.report(("teste", "mb"), "MalwareBazaar (ilustrativo)", "malwarebazaar", confidence=70)
        e1 = s.relate(obs, "indicates", mal, r1, 70, "família do pulso", "otx")
        if two_sources:
            s.relate(obs, "indicates", mal, r2, 75, "assinatura", "malwarebazaar")
        e2 = s.relate(grp, "uses", mal, r1, 80, "grupo usa o malware", "otx")
    return obs, mal, grp, e1, e2


def test_ioc_group_via_malware_is_inferred_lower_confidence_never_confirmed():
    obs, mal, grp, e1, e2 = _base()
    with kb() as s:
        assert s.status_of(e1) == "confirmado", "aresta explícita com 2 fontes"
    res = inference.run()
    assert res["created"] == 1 and res["by_rule"] == {"ioc-grupo-via-malware": 1}
    edges = inference.inferred_edges()
    e = edges[0]
    assert (e["source"], e["relationship_type"], e["target"]) == (obs, "related-to", grp)
    assert e["inferred"] is True and e["status"] == "inferido" and e["confidence"] < 70 and e["confidence"] <= 60
    assert set(e["source_edges"]) == {e1, e2}
    prov = graph.provenance(e["id"])
    assert prov["status"] == "inferido" and "INFERIDA" in prov["explanation"]
    assert prov["inference"]["rule"] == "ioc-grupo-via-malware" and {x["id"] for x in prov["inference"]["source_edges"]} == {e1, e2}
    nb = graph.neighbors(obs)
    inf = [x for x in nb["edges"] if x.get("inferred")]
    assert inf and all(x["status"] != "confirmado" for x in inf)
    b = graph.bundle([obs, grp])
    rel = next(o for o in b["objects"] if o["id"] == e["id"])
    assert rel["x_cti_inferred"] is True and rel["x_cti_rule"] == "ioc-grupo-via-malware"


def test_explicit_relationship_wins_over_inference():
    obs, mal, grp, *_ = _base()
    with kb() as s:
        rep = s.report(("teste", "x"), "Relato explícito", "otx", confidence=60)
        s.relate(obs, "related-to", grp, rep, 60, "ligação explícita", "otx")
    res = inference.run()
    assert res["created"] == 0 and res["skipped_explicit"] == 1 and inference.inferred_edges() == []


def test_idempotent_and_retraction_when_source_edge_disappears():
    obs, mal, grp, e1, e2 = _base()
    assert inference.run()["created"] == 1
    again = inference.run()
    assert again["created"] == 0 and again["kept"] == 1 and again["removed"] == 0
    rid = inference.inferred_edges()[0]["id"]
    with kb() as s:
        s.c.execute("DELETE FROM kb_relationships WHERE id=?", (e2,))
    gone = inference.run()
    assert gone["removed"] == 1 and inference.inferred_edges() == []
    with kb() as s:
        assert not s.c.execute("SELECT 1 FROM kb_relationships WHERE id=?", (rid,)).fetchone()
        assert not s.c.execute("SELECT 1 FROM kb_report_refs WHERE ref_id=?", (rid,)).fetchone()


def _victims(grp, rows):
    with kb() as s:
        rep = s.report(("teste", "rw"), "ransomware.live (ilustrativo)", "ransomware.live", confidence=15)
        for name, sector, country in rows:
            vid = s.upsert_object({"type": "identity", "id": stix.stable_id("identity", "vitima", name),
                                   "name": name, "identity_class": "organization", "sectors": [sector], "x_cti_country": country},
                                  origin="ransomware.live", confidence=15)
            s.relate(grp, "targets", vid, rep, 15, "alegação", "ransomware.live", unverified=True)


def test_sector_and_country_from_alleged_victims_with_minimum():
    obs, mal, grp, *_ = _base()
    _victims(grp, [("Loja Exemplo A", "Varejo", "BR"), ("Loja Exemplo B", "Varejo", "BR"), ("Empresa Exemplo MX", "Indústria", "MX")])
    res = inference.run()
    edges = inference.inferred_edges()
    names = {(e["rule"], e["target_name"]) for e in edges}
    assert ("grupo-setor-pais", "Setor: Varejo") in names and ("grupo-setor-pais", "País: BR") in names
    assert ("ioc-setor-pais", "Setor: Varejo") in names and ("ioc-setor-pais", "País: BR") in names
    assert not any(n in ("País: MX", "Setor: Indústria") for _, n in names), "abaixo do mínimo de vítimas"
    assert all(e["status"] == "inferido" and e["confidence"] <= 30 for e in edges if e["rule"] != "ioc-grupo-via-malware")
    inferred_ids = {e["id"] for e in edges}
    assert all(not (set(e["source_edges"]) & inferred_ids) for e in edges), "sem encadeamento de inferências"
    assert res["by_rule"]["grupo-setor-pais"] == 2


def test_rule_toggle_via_api_admin_only():
    _base()
    inference.run()
    with TestClient(app) as client:
        r = client.get("/api/inference/rules").json()
        assert {x["id"] for x in r["rules"]} == set(inference.RULES) and all(x["enabled"] for x in r["rules"])
        off = client.post("/api/inference/rules/ioc-grupo-via-malware", json={"enabled": False}).json()
        assert off["rule"]["enabled"] is False and off["run"]["removed"] == 1 and inference.inferred_edges() == []
        on = client.post("/api/inference/rules/ioc-grupo-via-malware", json={"enabled": True}).json()
        assert on["run"]["created"] == 1
        assert client.post("/api/inference/rules/nao-existe", json={"enabled": True}).status_code == 404
        run = client.post("/api/inference/run").json()
        assert run["kept"] == 1 and "decay" in run
        assert client.get("/api/inference/runs").json()["runs"][0]["trigger"].startswith("sob demanda")
        assert client.get("/api/inference/edges", params={"rule": "ioc-grupo-via-malware"}).json()["edges"]
    from cti import auth
    auth.create_user("analista.inf", "Senha-de-analista-2026!", "analista")
    with TestClient(app) as an:
        an._cti_login_done = True
        an._cti_csrf = an.post("/api/auth/login", json={"username": "analista.inf", "password": "Senha-de-analista-2026!"}).json()["csrf_token"]
        assert an.get("/api/inference/rules").status_code == 200
        assert an.post("/api/inference/run").status_code == 403
        assert an.post("/api/inference/rules/ioc-grupo-via-malware", json={"enabled": False}).status_code == 403
        assert an.post("/api/decay/settings", json={"expire_score": 30}).status_code == 403


# ----------------------------------------------------------------------------- decaimento
def _ioc(kind, value, days, conf=80):
    with kb() as s:
        oid = s.observable(kind, value, last_seen=_iso(days), origin="teste")
        s.c.execute("UPDATE kb_objects SET confidence=?, last_seen=? WHERE id=?", (conf, _iso(days), oid))
    return oid


def test_decay_half_life_per_type_and_valid_until():
    ip = _ioc("ipv4", "203.0.113.70", 7)
    dom = _ioc("domain", "c2-decai.example.com", 30)
    h = _ioc("sha256", "cd34" * 16, 180)
    out = {i["id"]: i for i in decay.listing()["items"]}
    assert abs(out[ip]["current_score"] - 40) <= 1 and out[ip]["half_life_days"] == 7
    assert abs(out[dom]["current_score"] - 40) <= 1 and out[dom]["half_life_days"] == 30
    assert abs(out[h]["current_score"] - 40) <= 1 and out[h]["half_life_days"] == 180
    vu = datetime.fromisoformat(out[ip]["valid_until"])
    expected = datetime.fromisoformat(out[ip]["last_evidence"]) + timedelta(days=14)  # 7 × log2(80/20)
    assert abs((vu - expected).total_seconds()) < 120 and out[ip]["status"] == "ativo"
    d = decay.detail(ip)
    scores = [p["score"] for p in d["curve"]]
    assert scores[0] == 80 and scores == sorted(scores, reverse=True) and d["expire_score"] == 20


def test_expired_iocs_excluded_from_feeds_and_bundle_then_revived_by_sighting():
    old = _ioc("ipv4", "198.51.100.71", 20)  # 80 × 0,5^(20/7) ≈ 11 < 20
    fresh = _ioc("ipv4", "198.51.100.72", 1)
    lst = {i["id"]: i for i in decay.listing()["items"]}
    assert lst[old]["status"] == "vencido" and lst[fresh]["status"] == "ativo"
    feed = decay.feed("json")
    assert feed["expired_excluded"] and {i["id"] for i in feed["iocs"]} == {fresh}
    assert "198.51.100.71" not in decay.feed("csv") and "198.51.100.72" in decay.feed("csv")
    st = decay.feed("stix")
    assert any(o["id"] == fresh for o in st["objects"]) and not any(o["id"] == old for o in st["objects"])
    assert not any(o["id"] == old for o in graph.bundle([old, fresh])["objects"]), "vencido fora das exportações"
    assert any(o["id"] == old for o in graph.bundle([old], include_expired=True)["objects"])
    with kb() as s:  # novo avistamento no ambiente → revalorização
        rep = s.report(("teste", "sighting"), "Correlação (ilustrativa)", "correlacao", confidence=80)
        s.sighting(old, s.source_identity("correlacao"), rep, 1, _iso(0), _iso(0), "visto de novo no Wazuh (simulado)")
    lst = {i["id"]: i for i in decay.listing()["items"]}
    assert lst[old]["status"] == "ativo" and lst[old]["revived_count"] == 1 and lst[old]["age_days"] < 1


def test_decay_settings_and_api():
    ip = _ioc("ipv4", "192.0.2.73", 20)
    with TestClient(app) as client:
        assert client.get(f"/api/decay/iocs/{ip}").json()["status"] == "vencido"
        r = client.post("/api/decay/settings", json={"half_life_days": {"ip": 60}})
        assert r.status_code == 200 and r.json()["half_life_days"]["ip"] == 60
        assert client.get(f"/api/decay/iocs/{ip}").json()["status"] == "ativo"
        assert client.post("/api/decay/settings", json={"half_life_days": {"ip": 0}}).status_code == 422
        assert client.post("/api/decay/settings", json={"half_life_days": {"xyz": 5}}).status_code == 422
        lst = client.get("/api/decay/iocs", params={"status": "ativo", "type": "ip"}).json()
        assert lst["count"] == 1 and lst["items"][0]["type_label"] == "IP"
        assert client.get("/api/decay/iocs", params={"status": "zzz"}).status_code == 422
        csv = client.get("/api/decay/feed", params={"format": "csv"})
        assert csv.status_code == 200 and "text/csv" in csv.headers["content-type"] and "192.0.2.73" in csv.text
        assert client.get("/api/decay/feed", params={"format": "xml"}).status_code == 422
        assert client.get(f"/api/knowledge/provenance/{ip}").json()["decay"]["half_life_days"] == 60
        assert client.post("/api/decay/refresh").json()["total"] >= 1


def test_scheduler_disabled_with_zero(monkeypatch):
    monkeypatch.setenv("CTI_INFERENCE_INTERVAL_MINUTES", "0")
    monkeypatch.setitem(inference._sched, "thread", None)
    inference.start_scheduler()
    assert inference._sched["thread"] is None


def test_dashboard_inference_and_decay_buttons_map_to_routes():
    html = (ROOT / "docs" / "CTI_v2.4.2_Dashboard_Completo.html").read_text(encoding="utf-8")
    api_src = (ROOT / "cti" / "api.py").read_text(encoding="utf-8")
    m = re.search(r"const INFDEC=\{(.*?)\};", html, re.S)
    assert m
    for key, spec in re.findall(r"(\w+):'([A-Z]+ /api/[^']+)'", m.group(1)):
        method, path = spec.split(" ")
        pattern = re.escape(f'@app.{method.lower()}("{path}")').replace(re.escape("{id}"), r"\{\w+\}")
        assert re.search(pattern, api_src), f"{key}: {spec}"
    for b in ("infLoad", "infRun", "decLoad", "decRefresh", "decSave", "decFeedJson", "decFeedCsv", "decFeedStix"):
        assert f'id="{b}"' in html, b
    assert "inferido" in html and "Decaimento" in html
