"""Etapa 3 da v2.4.0: feeds TAXII/RSS/CSV/JSON, servidor TAXII 2.1, CrowdStrike Falcon, Wazuh, fila de envio e avistamentos.

Testes de CONTRATO SIMULADOS: todo serviço externo é o falso de ``tests/fake_ext.py`` (sem rede). Os caminhos dos
serviços reais vêm da documentação pública conhecida e precisam ser validados com a versão instalada/tenant."""
import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cti import egress, falcon, feeds, push_queue, sightings, taxii_server, vault, wazuh
from cti.api import app
from cti.knowledge import decay, stix
from cti.knowledge.store import kb
from tests import fake_ext

ROOT = Path(__file__).resolve().parents[1]
VPW = "senha-do-cofre-etapa3"


@pytest.fixture
def ext(monkeypatch):
    return fake_ext.install(monkeypatch)


def _vault(**secrets):
    if not vault.is_initialized():
        vault.initialize(VPW)
    tok = vault.login(VPW)
    for k, v in secrets.items():
        vault.set_secret(tok, k, v)
    return tok


def _taxii_feed(**kw):
    _vault(FEED_CREDENTIAL_1="leitor-feed:senha-feed-exemplo")
    data = {"kind": "taxii", "name": "TAXII Exemplo", "url": "https://taxii.example.com/taxii2/", "tlp": "TLP:AMBER", "confidence": 75,
            "auth_kind": "basic", "secret_slot": "FEED_CREDENTIAL_1", "collection_id": "col-exemplo-1", **kw}
    return feeds.save_feed(data, "admin.teste")


def _active_ioc(ioc_type, value, conf=80):
    from datetime import datetime, timezone
    with kb() as s:
        oid = s.observable(ioc_type, value, last_seen=datetime.now(timezone.utc).isoformat(), origin="teste")
        s.c.execute("UPDATE kb_objects SET confidence=? WHERE id=?", (conf, oid))
    decay.refresh()
    return oid


# ----------------------------------------------------------------------------- política de saída (SSRF)
def test_egress_policy(ext, monkeypatch):
    for bad, msg in (("http://feeds.example.com/x", "HTTPS"), ("https://u:p@feeds.example.com/", "usuário"),
                     ("https://127.0.0.1/", "interno"), ("https://10.1.2.3/", "interno"), ("https://[::1]/", "interno"),
                     ("https://interno.example.com/", "interno"), ("https://meta.example.com/latest", "interno"),
                     ("https://localhost/", "local"), ("https://nao-existe.invalid/", "resolver")):
        with pytest.raises(egress.EgressError) as ei:
            egress.validate_url(bad)
        assert msg in str(ei.value), bad
    assert egress.validate_url("https://feeds.example.com/iocs.csv")
    monkeypatch.setenv("CTI_EGRESS_INTERNAL_ALLOWLIST", "interno.example.com, 10.0.0.0/24")
    assert egress.validate_url("https://interno.example.com:55000/")
    assert egress.validate_url("https://10.0.0.9/")
    with pytest.raises(egress.EgressError):
        egress.validate_url("https://meta.example.com/")  # metadados continuam bloqueados (fora da lista)
    ext.redirect = True
    with pytest.raises(egress.EgressError) as ei:
        egress.request("GET", "https://feeds.example.com/rss.xml")
    assert "Redirecionamento recusado" in str(ei.value)
    ext.redirect, ext.big = False, True
    with pytest.raises(egress.EgressError) as ei:
        egress.request("GET", "https://feeds.example.com/rss.xml")
    assert "limite" in str(ei.value)
    assert egress.redact("Authorization: Bearer abc.def secret=xyz123", "xyz123") == "Authorization: Bearer *** secret=***"


# ----------------------------------------------------------------------------- cliente TAXII 2.1 e importação
def test_taxii_discover_same_origin_and_headers(ext):
    _vault(FEED_CREDENTIAL_1="leitor-feed:senha-feed-exemplo")
    out = feeds.taxii_discover("https://taxii.example.com/taxii2/", "basic", "FEED_CREDENTIAL_1")
    assert out["api_roots"] == ["https://taxii.example.com/api1/"]
    assert out["ignored_roots"] == ["https://outra-origem.example.net/api9/"]
    assert out["roots"][0]["collections"][0]["id"] == "col-exemplo-1"
    assert all(r["headers"]["accept"] == "application/taxii+json;version=2.1" for r in ext.log)
    assert all(r["host"] == "taxii.example.com" for r in ext.log)


def test_taxii_import_pagination_tlp_dedupe_provenance(ext):
    f = _taxii_feed()
    run = feeds.run_feed(f["id"], "teste")
    assert run["status"].startswith("ok"), run
    assert run["pages"] == 3 and run["fetched"] == 8
    assert run["detail"]["skipped_by_reason"] == {"marcação/extensão (não importada)": 1, "tipo não suportado: location": 1}
    objs = [r for r in ext.log if r["path"].endswith("/objects/")]
    assert [r["params"].get("next") for r in objs] == [None, "3", "6"]
    with kb() as s:
        mal = s.get_raw(fake_ext.MAL)
        assert mal and "x_cti_inferred" not in mal and mal["x_cti_feed"] == "TAXII Exemplo"
        assert mal["confidence"] == 75  # teto da confiança do feed
        red = s.c.execute("SELECT tlp FROM kb_objects WHERE id=?", (fake_ext.IND_RED,)).fetchone()[0]
        assert red == "TLP:RED"  # a marcação recebida é mantida
        obs = s.find_alias("value:ipv4-addr:203.0.113.77")
        assert obs and s.c.execute("SELECT 1 FROM kb_relationships WHERE source_ref=? AND relationship_type='based-on' AND target_ref=?",
                                   (fake_ext.IND_IP, obs)).fetchone()
        assert s.get_raw(fake_ext.REL)["relationship_type"] == "indicates"
        assert s.c.execute("SELECT COUNT(*) FROM kb_report_refs WHERE report_id=?", (run["report_id"],)).fetchone()[0] >= 6
    assert feeds.get_feed(f["id"])["cursor"] == "2026-12-10T10:00:08.000Z"
    again = feeds.run_feed(f["id"], "teste")  # added_after = cursor → nada novo
    assert again["fetched"] == 0 and again["cursor_before"] == "2026-12-10T10:00:08.000Z"
    with sqlite3.connect(str(Path(__import__("os").environ["CTI_DB_PATH"]))) as c:
        c.execute("UPDATE feeds SET cursor=NULL WHERE id=?", (f["id"],))
    third = feeds.run_feed(f["id"], "teste")
    assert third["created"] == 0 and third["duplicates"] >= 5  # dedupe pelo id STIX
    assert len(feeds.runs(f["id"])) == 3


def test_taxii_bad_credential_is_redacted(ext):
    f = _taxii_feed()
    _vault(FEED_CREDENTIAL_1="leitor-feed:senha-errada-999")
    run = feeds.run_feed(f["id"])
    assert run["status"] == "erro" and "autenticação" in run["error"] and "senha-errada-999" not in json.dumps(run)
    assert feeds.get_feed(f["id"])["last_status"] == "erro"


def test_feed_validation():
    with pytest.raises(egress.EgressError):
        feeds.save_feed({"kind": "rss", "name": "x", "url": "http://feeds.example.com/rss.xml"})
    with pytest.raises(ValueError):
        feeds.save_feed({"kind": "taxii", "name": "x", "url": "https://192.0.2.10/taxii2/"})
    with pytest.raises(ValueError):
        feeds.save_feed({"kind": "csv", "name": "x", "url": "https://192.0.2.11/i.csv", "auth_kind": "basic"})
    with pytest.raises(ValueError):
        feeds.save_feed({"kind": "csv", "name": "x", "url": "https://192.0.2.11/i.csv", "mapping": {}})
    with pytest.raises(ValueError):
        feeds.save_feed({"kind": "rss", "name": "x", "url": "https://192.0.2.11/r", "interval_minutes": 5})


def test_rss_and_ioc_feeds_with_mapping(ext):
    rss = feeds.save_feed({"kind": "rss", "name": "Blog Exemplo", "url": "https://feeds.example.com/rss.xml", "tlp": "TLP:CLEAR",
                           "confidence": 60, "extract_iocs": True})
    r = feeds.run_feed(rss["id"])
    assert r["detail"]["types"]["report"] == 2 and r["detail"]["types"].get("ipv4-addr") == 1
    csvf = feeds.save_feed({"kind": "csv", "name": "CSV Exemplo", "url": "https://feeds.example.com/iocs.csv", "tlp": "TLP:GREEN",
                            "confidence": 80, "mapping": {"value": "indicador", "type": "tipo", "confidence": "confianca", "first_seen": "visto_em"}})
    r = feeds.run_feed(csvf["id"])
    assert r["created"] == 4 and r["skipped"] == 1, r
    with kb() as s:
        oid = s.find_alias("value:domain-name:dominio-ruim.exemplo-falso.net")
        row = s.c.execute("SELECT confidence, tlp FROM kb_objects WHERE id=?", (oid,)).fetchone()
        assert tuple(row) == (80, "TLP:GREEN")  # 90 limitado ao teto 80
    jf = feeds.save_feed({"kind": "json", "name": "JSON Exemplo", "url": "https://feeds.example.com/iocs.json", "confidence": 70,
                          "mapping": {"json_path": "data.items", "value": "ioc", "type": "kind", "confidence": "score", "first_seen": "first"}})
    r = feeds.run_feed(jf["id"])
    assert r["created"] == 2 and r["detail"]["skipped_by_reason"] == {"CVE não é IOC de observável": 1}
    again = feeds.run_feed(csvf["id"])
    assert again["created"] == 0 and again["updated"] == 4


def test_mapping_preview_from_pasted_sample():
    out = feeds.preview("csv", {"value": "valor", "delimiter": ";"}, sample="valor;obs\n203.0.113.9;x\nlixo;y\n")
    assert out["columns"] == ["valor", "obs"] and out["records"] == 2 and out["mapped_ok"] == 1
    assert out["rows"][0]["type"] == "ipv4" and not out["rows"][1]["ok"]
    j = feeds.preview("json", {"json_path": "itens"}, sample=json.dumps({"itens": [{"v": "198.51.100.5", "c": {"n": 1}}]}))
    assert "c.n" in j["columns"]


def test_scheduler_due(ext):
    f = feeds.save_feed({"kind": "rss", "name": "Agendado", "url": "https://feeds.example.com/rss.xml", "enabled": True, "interval_minutes": 30})
    assert f["id"] in feeds.due_feeds()
    feeds.tick()
    assert f["id"] not in feeds.due_feeds()
    assert feeds.get_feed(f["id"])["last_status"].startswith("ok")


# ----------------------------------------------------------------------------- servidor TAXII 2.1
def _shared_world():
    with kb() as s:
        rep = s.report(("teste", "taxii"), "Relatório de teste", "analista", confidence=80)
        green = s.observable("ipv4", "203.0.113.50", origin="teste", last_seen=stix.now())
        amber = s.observable("domain", "ambar.exemplo-falso.net", origin="teste", last_seen=stix.now())
        red = s.observable("domain", "vermelho.exemplo-falso.net", origin="teste", last_seen=stix.now())
        old = s.observable("ipv4", "198.51.100.200", origin="teste", last_seen="2026-01-01T00:00:00Z")
        own = s.observable("domain", "www.exemplo-marca.com", origin="teste", last_seen=stix.now())
        for oid, tlp, conf in ((green, "TLP:GREEN", 80), (amber, "TLP:AMBER", 80), (red, "TLP:RED", 90), (old, "TLP:CLEAR", 70), (own, "TLP:CLEAR", 0)):
            data = s.get_raw(oid)
            data["object_marking_refs"] = [stix.TLP[tlp]]
            s.c.execute("UPDATE kb_objects SET tlp=?, confidence=?, data_json=? WHERE id=?", (tlp, conf, json.dumps(data), oid))
        mal = s.named("malware", "Malware Compartilhado", "teste", None, 70, tlp="TLP:GREEN")
        s.relate(green, "related-to", mal, rep, 70, "teste", "teste", tlp="TLP:GREEN")
        s.relate(red, "related-to", mal, rep, 70, "teste", "teste", tlp="TLP:GREEN")
    with sqlite3.connect(__import__("os").environ["CTI_DB_PATH"]) as c:
        c.execute("UPDATE kb_objects SET last_seen='2026-01-01T00:00:00Z', modified='2026-01-01T00:00:00.000Z' WHERE id=?", (old,))
    decay.refresh()
    return {"green": green, "amber": amber, "red": red, "old": old, "own": own, "mal": mal}


def test_taxii_server_auth_scope_tlp_decay_pagination():
    w = _shared_world()
    with TestClient(app) as c:
        assert c.get("/taxii2/").status_code == 404  # desligado por padrão
        assert c.post("/api/taxii-server/enabled", json={"enabled": True}).json()["enabled"]
        r = c.get("/taxii2/")
        assert r.status_code == 401 and "Bearer" in r.headers["www-authenticate"] and r.headers["content-type"].startswith("application/taxii+json")
        default = taxii_server.DEFAULT_COLLECTION
        amber_col = c.post("/api/taxii-server/collections", json={"title": "Com AMBER", "allow_amber": True, "types": ["domain-name", "ipv4-addr"]}).json()
        tok = c.post("/api/taxii-server/tokens", json={"name": "CTI parceiro", "collections": [default], "days": 30}).json()
        assert tok["token"].startswith("ctitx_") and "não será exibido" in tok["aviso"]
        with sqlite3.connect(__import__("os").environ["CTI_DB_PATH"]) as db:
            dump = "\n".join(db.iterdump())
        assert tok["token"] not in dump and taxii_server._hash(tok["token"]) in dump
        assert "token" not in json.dumps(c.get("/api/taxii-server/status").json()["tokens"]).replace('"token":', "")  # só metadados
        H = {"Authorization": "Bearer " + tok["token"], "Accept": "application/taxii+json;version=2.1"}
        d = c.get("/taxii2/", headers=H)
        assert d.status_code == 200 and d.headers["content-type"] == "application/taxii+json;version=2.1"
        assert d.json()["api_roots"][0].endswith("/taxii2/cti/")
        assert c.get("/taxii2/cti/", headers=H).json()["versions"] == ["application/taxii+json;version=2.1"]
        cols = c.get("/taxii2/cti/collections/", headers=H).json()["collections"]
        assert [x["id"] for x in cols] == [default] and cols[0]["can_write"] is False
        assert c.get(f"/taxii2/cti/collections/{amber_col['id']}/objects/", headers=H).status_code == 404  # fora do escopo
        assert c.get("/taxii2/cti/collections/", headers={**H, "Accept": "text/html"}).status_code == 406
        objs = c.get(f"/taxii2/cti/collections/{default}/objects/", headers=H)
        ids = {o["id"] for o in objs.json()["objects"]}
        assert w["green"] in ids and w["mal"] in ids
        assert not ids & {w["amber"], w["red"], w["old"], w["own"]}  # AMBER sem permissão, RED nunca, vencido e sem score fora
        rels = [o for o in objs.json()["objects"] if o["type"] == "relationship"]
        assert len(rels) == 1 and rels[0]["source_ref"] == w["green"]  # a relação com o objeto RED não sai
        assert objs.headers["x-taxii-date-added-first"] <= objs.headers["x-taxii-date-added-last"]
        p1 = c.get(f"/taxii2/cti/collections/{default}/objects/", params={"limit": 1}, headers=H).json()
        assert p1["more"] is True and len(p1["objects"]) == 1
        p2 = c.get(f"/taxii2/cti/collections/{default}/objects/", params={"limit": 1, "next": p1["next"]}, headers=H).json()
        assert p2["objects"][0]["id"] != p1["objects"][0]["id"]
        typed = c.get(f"/taxii2/cti/collections/{default}/objects/", params={"match[type]": "malware"}, headers=H).json()
        assert [o["type"] for o in typed["objects"]] == ["malware"]
        future = c.get(f"/taxii2/cti/collections/{default}/objects/", params={"added_after": "2999-01-01T00:00:00Z"}, headers=H).json()
        assert future == {"more": False, "objects": []}
        man = c.get(f"/taxii2/cti/collections/{default}/manifest/", headers=H).json()
        assert {m["media_type"] for m in man["objects"]} == {"application/stix+json;version=2.1"}
        one = c.get(f"/taxii2/cti/collections/{default}/objects/{w['green']}/", headers=H)
        assert one.status_code == 200 and one.json()["objects"][0]["id"] == w["green"]
        assert c.get(f"/taxii2/cti/collections/{default}/objects/{w['red']}/", headers=H).status_code == 404
        tok2 = c.post("/api/taxii-server/tokens", json={"name": "AMBER", "collections": [amber_col["id"]]}).json()
        H2 = {"Authorization": "Bearer " + tok2["token"]}
        amb = {o["id"] for o in c.get(f"/taxii2/cti/collections/{amber_col['id']}/objects/", headers=H2).json()["objects"]}
        assert w["amber"] in amb and w["red"] not in amb  # AMBER habilitado na coleção; RED nunca
        assert c.post(f"/api/taxii-server/tokens/{tok['id']}/revoke").status_code == 200
        assert c.get("/taxii2/", headers=H).status_code == 401
        st = c.get("/api/taxii-server/status").json()
        sync = {s["token"]: s for s in st["sync"]}
        assert sync["CTI parceiro"]["state"] == "revogado" and sync["CTI parceiro"]["objects_served"] >= 3


def test_instance_to_instance_sync_via_taxii_client(ext, monkeypatch):
    """Outra instância do CTI assina este servidor pelo cliente TAXII (ponte HTTP SIMULADA para o próprio app)."""
    _shared_world()
    with TestClient(app) as c:
        c.post("/api/taxii-server/enabled", json={"enabled": True})
        tok = c.post("/api/taxii-server/tokens", json={"name": "Sincronização", "collections": [taxii_server.DEFAULT_COLLECTION]}).json()

        class Bridge:
            def request(self, method, url, headers=None, params=None, **_):
                from urllib.parse import urlsplit
                r = c.get(urlsplit(url).path, params=params or {}, headers=headers or {})
                return fake_ext.Resp(r.status_code, r.content, r.headers.get("content-type"), {k: v for k, v in r.headers.items()})
        monkeypatch.setattr(egress, "SESSION_FACTORY", Bridge)
        _vault(FEED_CREDENTIAL_2=tok["token"])
        f = feeds.save_feed({"kind": "taxii", "name": "CTI parceiro", "url": "https://outro-cti.example.com/taxii2/", "auth_kind": "bearer",
                             "secret_slot": "FEED_CREDENTIAL_2", "collection_id": taxii_server.DEFAULT_COLLECTION, "tlp": "TLP:GREEN"})
        disc = feeds.taxii_discover(f["url"], "bearer", "FEED_CREDENTIAL_2")
        assert disc["roots"] == [] and disc["ignored_roots"]  # o host anunciado pela ponte difere: só a mesma origem é seguida
        feeds.save_feed({**f, "api_root": "https://outro-cti.example.com/taxii2/cti/"})
        run = feeds.run_feed(f["id"], "sincronização")
        assert run["status"].startswith("ok") and run["fetched"] >= 3 and run["duplicates"] >= 1
        assert c.get("/api/taxii-server/status").json()["sync"][0]["use_count"] >= 1


# ----------------------------------------------------------------------------- CrowdStrike Falcon
def test_falcon_oauth_errors_and_rate_limit(ext):
    with pytest.raises(falcon.FalconError) as ei:
        falcon.FalconClient()  # cofre bloqueado
    assert "Cofre bloqueado" in str(ei.value)
    _vault(FALCON_CLIENT_CREDENTIALS="id-falcon-exemplo:segredo-errado-xyz")
    with pytest.raises(falcon.FalconError) as ei:
        falcon.FalconClient().test()
    assert "recusou as credenciais" in str(ei.value) and "segredo-errado-xyz" not in str(ei.value)
    _vault(FALCON_CLIENT_CREDENTIALS="id-falcon-exemplo:segredo-falcon-exemplo-123")
    falcon.reset_tokens()
    ext.falcon_throttle = 2
    out = falcon.FalconClient().test()
    assert out["ok"] and out["base_url"] == "https://api.crowdstrike.com"
    assert [r["path"] for r in ext.log if r["host"] == "api.crowdstrike.com"].count("/iocs/queries/indicators/v1") == 3
    ext.falcon_throttle = 5
    with pytest.raises(falcon.FalconError) as ei:
        falcon.FalconClient().test()
    assert "429" in str(ei.value)
    falcon.save_settings({"cloud": "EU-1"})
    assert falcon.FalconClient().base == "https://api.eu-1.crowdstrike.com"
    with pytest.raises(ValueError):
        falcon.save_settings({"default_action": "prevent"})


def test_falcon_queue_approval_dry_run_send_and_expiry(ext):
    _vault(FALCON_CLIENT_CREDENTIALS="id-falcon-exemplo:segredo-falcon-exemplo-123")
    ip = _active_ioc("ipv4", "203.0.113.88", 90)
    h = _active_ioc("sha256", "d" * 64, 80)
    url = _active_ioc("url", "https://exemplo-falso.net/x", 80)
    cand = push_queue.candidates("falcon")
    assert {i["observable_id"] for i in cand["items"]} >= {ip, h} and url not in {i["observable_id"] for i in cand["items"]}
    out = push_queue.propose("falcon", [ip, url], "detect", "analista")
    assert len(out["created"]) == 1 and "não aceita" in out["skipped"][0]["reason"]
    bad = push_queue.propose("falcon", [ip], "prevent", "analista")
    assert not bad["created"]
    prev = push_queue.propose("falcon", [h], "prevent", "analista")["created"][0]
    det = out["created"][0]
    assert not [r for r in ext.log if r["path"] == "/iocs/entities/indicators/v1"]  # nada enviado ao propor
    with pytest.raises(PermissionError):
        push_queue.approve(prev, "admin")  # prevent exige confirmação explícita
    push_queue.approve(prev, "admin", confirm_prevent=True)
    push_queue.approve(det, "admin")
    dry = push_queue.dry_run("falcon")
    body = dry["requests"][0]["body"]["indicators"]
    assert {i["action"] for i in body} == {"detect", "prevent"} and all(i.get("expiration") for i in body)
    assert {i["severity"] for i in body} <= {"critical", "high", "medium", "low", "informational"}
    assert "segredo" not in json.dumps(dry) and not [r for r in ext.log if r["path"] == "/iocs/entities/indicators/v1"]
    sent = push_queue.send("falcon", "admin")
    assert sent["sent"] == 2 and len(ext.falcon_iocs) == 2
    items = {i["id"]: i for i in push_queue.listing("falcon")["items"]}
    assert items[det]["status"] == "enviado" and items[det]["remote_id"].startswith("falcon-ioc-")
    with sqlite3.connect(__import__("os").environ["CTI_DB_PATH"]) as c:  # IOC envelhece e vence
        c.execute("UPDATE kb_objects SET last_seen='2026-01-01T00:00:00Z', modified='2026-01-01T00:00:00.000Z' WHERE id=?", (ip,))
    review = push_queue.expiry_review("admin")
    assert len(review["removals_proposed"]) == 1 and len(ext.falcon_iocs) == 2  # remoção só PROPOSTA
    assert push_queue.expiry_review("admin")["removals_proposed"] == []  # sem duplicar propostas
    rid = review["removals_proposed"][0]
    push_queue.approve(rid, "admin")
    assert push_queue.dry_run("falcon")["requests"][0]["method"] == "DELETE"
    push_queue.send("falcon", "admin")
    assert len(ext.falcon_iocs) == 1
    assert {i["id"]: i for i in push_queue.listing("falcon")["items"]}[det]["status"] == "concluido"


def test_falcon_alerts_become_sightings(ext):
    _vault(FALCON_CLIENT_CREDENTIALS="id-falcon-exemplo:segredo-falcon-exemplo-123")
    with kb() as s:
        obs = s.observable("sha256", fake_ext.HASH, origin="teste")
        mal = s.named("malware", "Malware Exemplo Alerta", "teste", None, 80)
        grp = s.named("intrusion-set", "Grupo Exemplo Alerta", "teste", None, 80)
        rep = s.report(("teste", "fa"), "teste", "analista")
        s.relate(obs, "indicates", mal, rep, 80, "t", "teste")
        s.relate(mal, "attributed-to", grp, rep, 70, "t", "teste")
        s.observable("ipv4", "203.0.113.77", origin="teste")
    out = falcon.import_alerts(24)
    assert out["alerts"] == 3 and out["sightings"] == 2 and out["unknown"] == 1
    q = next(r for r in ext.log if r["path"] == "/alerts/queries/alerts/v2")
    assert q["params"]["filter"].startswith("created_timestamp:>'")
    lst = sightings.listing("falcon")
    hosts = {i["host"] for i in lst["items"]}
    assert hosts == {"estacao-07", "servidor-app-02"}
    item = next(i for i in lst["items"] if i["host"] == "estacao-07")
    names = {c["name"] for c in item["context"]}
    assert {"Malware Exemplo Alerta", "Grupo Exemplo Alerta"} <= names
    with kb() as s:
        sg = s.get_raw(item["id"])
        assert sg["type"] == "sighting" and sg["x_cti_source"] == "falcon" and not stix.validate_object(sg)


# ----------------------------------------------------------------------------- Wazuh
def test_wazuh_settings_ssrf_and_cdb_push_restart(ext, monkeypatch):
    with pytest.raises(egress.EgressError):
        wazuh.save_settings({"api_url": "https://interno.example.com:55000"})
    with pytest.raises(ValueError):
        wazuh.save_settings({"index_pattern": "cti-*"})
    monkeypatch.setenv("CTI_EGRESS_INTERNAL_ALLOWLIST", "interno.example.com")
    assert wazuh.save_settings({"api_url": "https://interno.example.com:55000"})["api_url"] == "https://interno.example.com:55000"
    wazuh.save_settings({"api_url": "https://wazuh-manager.example.com:55000", "indexer_url": "https://wazuh-indexer.example.com:9200"})
    _vault(WAZUH_API_CREDENTIALS="cti-api:senha-api-wazuh-1", WAZUH_INDEXER_CREDENTIALS="cti-leitura:senha-idx-wazuh-1")
    assert wazuh.WazuhAPI().test()["version"] == "v4.9.0"
    ip = _active_ioc("ipv4", "198.51.100.31", 85)
    url = _active_ioc("url", "https://exemplo-falso.net/painel", 80)
    ids = push_queue.propose("wazuh", [ip, url], "", "analista")["created"]
    for i in ids:
        push_queue.approve(i, "admin")
    dry = push_queue.dry_run("wazuh")
    lists = {r["list"]: r["body"] for r in dry["requests"]}
    assert lists == {"cti_ip": "198.51.100.31:cti-score-85\n", "cti_url": '"https://exemplo-falso.net/painel":cti-score-80\n'}
    assert not ext.wazuh_lists
    out = push_queue.send("wazuh", "admin")
    assert out["sent"] == 2 and out["restart_required"] and ext.wazuh_lists["cti_ip"].startswith("198.51.100.31")
    assert ext.wazuh_restarts == 0 and wazuh.status()["restart_required"]  # nunca reinicia sozinho
    with TestClient(app) as c:
        assert c.post("/api/wazuh/restart", json={"confirm": "sim"}).status_code == 422
        assert c.post("/api/wazuh/restart", json={"confirm": "REINICIAR"}).status_code == 200
    assert ext.wazuh_restarts == 1 and not wazuh.status()["restart_required"]
    g = wazuh.rules_guide()
    assert "etc/lists/cti_ip" in g["rules_xml"] and "systemctl restart wazuh-manager" in g["restart_command"]


def test_wazuh_indexer_read_only_sightings(ext):
    wazuh.save_settings({"indexer_url": "https://wazuh-indexer.example.com:9200"})
    _vault(WAZUH_INDEXER_CREDENTIALS="cti-leitura:senha-idx-wazuh-1")
    _active_ioc("ipv4", "198.51.100.31", 85)
    _active_ioc("sha256", fake_ext.HASH, 85)
    out = wazuh.import_alerts(12)
    assert out["alerts"] == 2 and out["sightings"] == 2
    calls = [r for r in ext.log if r["host"] == "wazuh-indexer.example.com"]
    assert [(r["method"], r["path"]) for r in calls] == [("POST", "/wazuh-alerts-*/_search")]
    q = calls[0]["json"]["query"]["bool"]
    assert q["filter"] == [{"range": {"timestamp": {"gte": "now-12h"}}}] and q["minimum_should_match"] == 1
    hosts = {i["host"] for i in sightings.listing("wazuh")["items"]}
    assert hosts == {"srv-web-01", "srv-arq-02"}
    with pytest.raises(ValueError):
        wazuh.import_alerts(500)


# ----------------------------------------------------------------------------- rotas, permissões e painel
def test_routes_permissions_and_overview(ext):
    from cti import auth
    with TestClient(app) as adm:
        assert adm.get("/api/integrations/overview").status_code == 200
        auth.create_user("analista.e3", "Senha-de-analista-2026!", "analista")
        an = TestClient(app)
        an._cti_login_done = True
        an._cti_csrf = an.post("/api/auth/login", json={"username": "analista.e3", "password": "Senha-de-analista-2026!"}).json()["csrf_token"]
        for path, body in (("/api/feeds", {"kind": "rss", "name": "x", "url": "https://feeds.example.com/rss.xml"}),
                           ("/api/taxii-server/tokens", {"name": "x", "collections": []}), ("/api/falcon/test", {}),
                           ("/api/wazuh/restart", {"confirm": "REINICIAR"}), ("/api/push/1/approve", {}), ("/api/push/send", {"target": "falcon"}),
                           ("/api/push/expiry-review", {})):
            assert an.post(path, json=body).status_code == 403, path
        assert an.post("/api/push/propose", json={"target": "falcon", "observable_ids": ["x"]}).status_code == 200
        assert an.post("/api/push/dry-run", json={"target": "wazuh"}).status_code == 200
        assert an.get("/api/sightings").status_code == 200 and an.get("/api/push/queue").status_code == 200
        r = adm.post("/api/feeds", json={"kind": "rss", "name": "Blog", "url": "https://feeds.example.com/rss.xml"})
        assert r.status_code == 200
        assert adm.post(f"/api/feeds/{r.json()['id']}/run").json()["created"] == 2
        assert adm.post("/api/feeds", json={"kind": "rss", "name": "x", "url": "https://127.0.0.1/rss"}).status_code == 422
        assert adm.post("/api/falcon/test").status_code == 502  # cofre bloqueado → erro explicado
        assert any("feeds: importar agora" in a["action"] for a in adm.get("/api/active/audit").json()["events"])


def test_vault_slots_and_dashboard_contract():
    for name in ("FALCON_CLIENT_CREDENTIALS", "WAZUH_API_CREDENTIALS", "WAZUH_INDEXER_CREDENTIALS", "FEED_CREDENTIAL_1", "FEED_CREDENTIAL_6"):
        assert name in vault.ALLOWED_SECRETS
    html = (ROOT / "docs" / "CTI_v2.4.2_Dashboard_Completo.html").read_text(encoding="utf-8")
    for needle in ('id="feeds"', 'id="taxiisrv"', 'id="pushq"', 'id="sightings"', 'data-page="feeds"', "Fila de envio ao Falcon",
                   "/api/push/dry-run", "/api/taxii-server/tokens", "/api/feeds/preview", "/api/wazuh/rules-guide", "<option>FALCON_CLIENT_CREDENTIALS</option>"):
        assert needle in html, needle
