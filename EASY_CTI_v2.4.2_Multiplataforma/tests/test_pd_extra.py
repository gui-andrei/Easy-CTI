"""Etapa 4 (v2.4.0): tlsx, uncover, asnmap, vulnx e notify — TESTES SIMULADOS.

Nenhum binário da ProjectDiscovery é executado: ``tests/fake_pd4.py`` substitui o subprocesso e devolve saídas no formato
documentado. Domínios fictícios (*.exemplo-marca.com, example.com), faixas de documentação e ASNs de documentação.
"""
import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cti import active_findings as af, asnmap, notify, pdtools, spiderfoot as sf, tlsx_posture, uncover, vault, vulnx
from cti.api import app
from tests import fake_pd4

TARGET = "exemplo-marca.com"
PW = "senha-administrativa-123"
SECRETS = {"SHODAN_API_KEY": "chave-shodan-exemplo-0001", "UNCOVER_CENSYS_CREDENTIALS": "id-censys-exemplo:segredo-censys-exemplo",
           "UNCOVER_FOFA_CREDENTIALS": "analista@example.com:chave-fofa-exemplo", "PDCP_API_KEY": "pdcp-chave-exemplo-0002",
           "NOTIFY_TEAMS_WEBHOOK": "https://exemplo.webhook.office.com/webhookb2/abc/IncomingWebhook/segredo-teams-0003",
           "NOTIFY_SLACK_WEBHOOK": "https://hooks.slack.com/services/T000/B000/segredo-slack-0004",
           "NOTIFY_SMTP_CREDENTIALS": "alertas@example.com:senha-smtp-0005"}


@pytest.fixture
def pd(monkeypatch):
    fake = fake_pd4.FakePD4()
    monkeypatch.setattr(pdtools, "RUNNER", fake)
    monkeypatch.setattr(pdtools, "binary", lambda tool: None if tool in fake.missing else f"/opt/pd/{tool}")
    monkeypatch.setattr(notify, "SYNC", True)
    monkeypatch.setitem(af.HOOKS, "kev", lambda: {})
    monkeypatch.setitem(af.HOOKS, "epss", lambda cves: {})
    monkeypatch.setitem(af.HOOKS, "nvd", lambda cpe, ver: [])
    return fake


def unlock(secrets=True):
    if not vault.is_initialized():
        vault.initialize(PW)
    tok = vault.login(PW)
    if secrets:
        for k, v in SECRETS.items():
            vault.set_secret(tok, k, v)
    return tok


def authorize(value=TARGET, valid="2099-12-31"):
    return sf.add_scope(value, "ativos próprios", "CISO Exemplo", "CHAMADO-2026-004", valid)


def chmod_ok(path) -> bool:
    """Alguns sistemas de arquivos montados (ex.: o do ambiente de validação) ignoram chmod: a conferência de 0600/0700
    só vale onde o FS respeita permissões POSIX."""
    probe = Path(path) / ".probe-chmod"
    probe.write_text("x")
    os.chmod(probe, 0o600)
    ok = (probe.stat().st_mode & 0o777) == 0o600
    probe.unlink()
    return ok


def all_argv(fake):
    return " ".join(" ".join(c["args"]) for c in fake.calls)


def tls_scan(client, headers, **body):
    return client.post("/api/tlsx/scan", json={"target": TARGET, "confirm_active": True, "confirm_target": TARGET, "wait": True, **body},
                       headers=headers)


# ----------------------------------------------------------------------------- tlsx
def test_tlsx_command_parser_and_findings():
    args = tlsx_posture.cmd_tlsx("/dados/lista.txt", "443,8443")
    assert args[:4] == ["-l", "/dados/lista.txt", "-p", "443,8443"] and "-json" in args and "-ce" in args
    assert "-ce" not in tlsx_posture.cmd_tlsx("/x", "443", enumerate_ciphers=False)
    from datetime import datetime, timezone
    now = datetime(2026, 12, 16, tzinfo=timezone.utc)
    text = "\n".join(r if isinstance(r, str) else json.dumps(r) for r in fake_pd4.tlsx_records()) + "\n[]\n"
    p = tlsx_posture.parse_tlsx(text, now)
    assert p["invalid_lines"] == 2 and len(p["records"]) == 4
    www = next(r for r in p["records"] if r["host"] == f"www.{TARGET}")
    assert www["days_left"] == 4 and www["versions"] == ["tls10", "tls11", "tls12"] and www["weak_ciphers"]["insecure"]
    fs = tlsx_posture.to_findings([r for r in p["records"] if "fora" not in r["host"]], TARGET, 30)
    assert any(f["asset"] == f"www.{TARGET}" and f["title"].startswith("Certificado TLS vence em 4 dia(s)") and f["severity"] == "alto" for f in fs)
    assert any(f["asset"] == f"vpn.{TARGET}" and f["severity"] == "crítico" and "vencido" in f["title"] for f in fs)
    assert any("autoassinado" in f["title"] for f in fs) and any("não confere" in f["title"] for f in fs)
    legacy = next(f for f in fs if "Protocolo legado" in f["title"])
    assert legacy["severity"] == "alto" and "TLS 1.0" in legacy["title"] and legacy["priority"] == 6
    assert next(f for f in fs if "Cifras inseguras" in f["title"])["evidence_label"] == "observado na conexão TLS (tlsx)"
    assert not any(f["asset"] == f"painel.{TARGET}" for f in fs)  # TLS 1.2/1.3, certificado válido


def test_tlsx_gate_scope_history_and_score(pd):
    authorize()
    af.save_inventory("semente", TARGET, {f"www.{TARGET}": {"in_scope": True}, f"vpn.{TARGET}": {"in_scope": True},
                                          f"painel.{TARGET}": {"in_scope": True}, "cdn.example.org": {"in_scope": True}})
    with TestClient(app) as client:
        assert tls_scan(client, {}).status_code == 403  # sem sessão do cofre
        headers = {"X-Admin-Token": unlock()}
        assert tls_scan(client, headers, confirm_target="errado").status_code == 403
        assert tls_scan(client, headers, target="192.0.2.10", confirm_target="192.0.2.10").status_code == 403  # fora do escopo
        r = tls_scan(client, headers)
        assert r.status_code == 200
        run = client.get(f"/api/tlsx/runs/{r.json()['run_id']}").json()
        assert run["status"] == "concluída" and run["counts"]["fora_escopo"] >= 2, run
        tl = [c for c in pd.calls if c["tool"] == "tlsx"][-1]
        assert "cdn.example.org" not in tl["args"] and not any("fora" in a for a in tl["args"])
        body = client.get("/api/tlsx/findings", params={"target": TARGET}).json()
        assert body["findings"] and {f["status"] for f in body["findings"]} == {"novo"} and body["diff"]["novos"]
        assert not any("fora-do-escopo" in f["asset"] for f in body["findings"])
        hosts = client.get("/api/tlsx/hosts", params={"target": TARGET}).json()["hosts"]
        assert {h["host"] for h in hosts} == {f"www.{TARGET}", f"vpn.{TARGET}", f"painel.{TARGET}"}
        # TLS entra na fila "Corrigir primeiro" (mesma tabela de achados ativos)
        assert any(f["evidence"] == "tlsx" for f in client.get("/api/active/findings", params={"target": TARGET}).json()["findings"])
        # 2ª execução: vpn corrigida; painel não respondeu → achados de painel (se houvesse) mantidos
        pd.tlsx = [r for r in fake_pd4.tlsx_records() if isinstance(r, dict) and r["host"] != f"vpn.{TARGET}"] + \
            [{"host": f"vpn.{TARGET}", "port": "443", "probe_status": True, "tls_version": "tls13", "not_after": "2027-12-01T00:00:00Z",
              "subject_cn": f"vpn.{TARGET}", "version_enum": ["tls12", "tls13"]}]
        tls_scan(client, headers)
        rows = client.get("/api/tlsx/findings", params={"target": TARGET}).json()
        st = {(f["asset"], f["status"]) for f in rows["findings"]}
        assert (f"vpn.{TARGET}", "corrigido") in st and (f"www.{TARGET}", "persistente") in st
        assert rows["diff"]["corrigidos"] and rows["diff"]["persistentes"]
        # 3ª: www sem resposta → achados de www continuam abertos (não viram "corrigido")
        pd.tlsx = [{"host": f"www.{TARGET}", "port": "443", "probe_status": False, "error": "timeout"}]
        tls_scan(client, headers)
        www = [f for f in client.get("/api/tlsx/findings", params={"target": TARGET}).json()["findings"] if f["asset"] == f"www.{TARGET}"]
        assert www and all(f["status"] == "persistente" for f in www)
        # score: desligado por padrão
        assert client.get("/api/tlsx/settings").json()["include_in_score"] is False
        assert tlsx_posture.score_adjustment(TARGET)["deduction"] > 0
        assert client.post("/api/tlsx/settings", json={"ports": "443;rm"}).status_code == 422
        assert client.post("/api/tlsx/settings", json={"include_in_score": True, "ports": "443,8443"}).json()["include_in_score"] is True
        assert any(e["action"] == "postura TLS (tlsx)" and e["outcome"] == "concluída" for e in client.get("/api/active/audit").json()["events"])


def test_tlsx_missing_binary_and_status(pd):
    authorize()
    pd.missing.add("tlsx")
    with TestClient(app) as client:
        headers = {"X-Admin-Token": unlock(False)}
        r = tls_scan(client, headers)
        assert r.status_code == 409 and "tlsx não encontrado" in r.json()["detail"]
        st = client.get("/api/tlsx/status").json()
        assert st["tool"]["installed"] is False and "não encontrado" in st["tool"]["message"]
        ov = client.get("/api/pd/overview").json()
        assert set(ov["tools"]) == {"tlsx", "uncover", "asnmap", "vulnx", "notify"} and ov["tools"]["tlsx"]["installed"] is False
        t = client.post("/api/active/tools/vulnx/test").json()
        assert t["version"] == "1.2.3" and [c for c in pd.calls if c["tool"] == "vulnx"][-1]["args"][1:] == ["version", "--disable-update-check"]


# ----------------------------------------------------------------------------- uncover
def test_uncover_keys_never_in_argv_scope_and_labels(pd, monkeypatch):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    authorize()
    unlock()
    with TestClient(app) as client:
        assert client.post("/api/uncover/search", json={"target": "outro-dominio.example.net"}).status_code == 403
        r = client.post("/api/uncover/search", json={"target": f"www.{TARGET}", "engines": ["shodan", "censys", "fofa", "zoomeye"], "limit": 20})
        assert r.status_code == 200, r.text
        out = r.json()
        assert out["target"] == TARGET and out["engines"] == ["shodan", "censys", "fofa"] and out["skipped_no_key"] == ["zoomeye"]
        call = [c for c in pd.calls if c["tool"] == "uncover"][-1]
        argv = " ".join(call["args"])
        assert '-shodan hostname:"exemplo-marca.com"' in argv and "-l 20" in argv and "-pc" in call["args"]
        for v in SECRETS.values():
            assert v not in argv and v.split(":")[-1] not in json.dumps(call["env"])
        (path, info), = call["files"].items()
        assert "chave-shodan-exemplo-0001" in info["content"] and "censys:\n  - \"id-censys-exemplo:segredo-censys-exemplo\"" in info["content"]
        if chmod_ok(pdtools.work_dir()):
            assert info["mode"] == 0o600 and info["dir_mode"] == 0o700
        assert not Path(path).exists() and not Path(path).parent.exists()  # apagado ao terminar
        assert out["counts"]["fora_escopo_descartados"] == 2 and out["counts"]["linhas_invalidas"] == 1
        res = client.get("/api/uncover/results", params={"target": TARGET}).json()["results"]
        assert res and all(x["confirmed"] is False and x["seen_by"].startswith("visto por ") for x in res)
        assert not any(x["ip"] == "198.51.100.77" for x in res)
        st = client.get("/api/uncover/status").json()
        assert st["engines"]["shodan"]["used_today"] == 1 and "créditos" in st["credit_note"]
        # ASN só com faixas do ASN já no escopo autorizado
        assert client.post("/api/uncover/search", json={"target": "AS64500"}).status_code == 403


def test_uncover_requires_external_lookups_and_keys(pd, monkeypatch):
    authorize()
    with TestClient(app) as client:
        assert client.post("/api/uncover/search", json={"target": TARGET}).status_code == 403  # CTI_EXTERNAL_LOOKUPS=false
        monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
        r = client.post("/api/uncover/search", json={"target": TARGET})
        assert r.status_code == 409 and "cofre" in r.json()["detail"]  # cofre bloqueado
        monkeypatch.setenv("CTI_UNCOVER_DAILY_QUERIES", "1")
        unlock()
        assert client.post("/api/uncover/search", json={"target": TARGET, "engines": ["shodan"]}).status_code == 200
        r = client.post("/api/uncover/search", json={"target": TARGET, "engines": ["shodan"]})
        assert r.status_code == 409 and "limite diário" in r.json()["detail"]


# ----------------------------------------------------------------------------- asnmap
def test_asnmap_suggests_only_and_admin_adds_with_authorization(pd, monkeypatch):
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
    with TestClient(app) as client:
        r = client.post("/api/asnmap/lookup", json={"query": TARGET})
        assert r.status_code == 409 and "PDCP_API_KEY" in r.json()["detail"]
        tok = unlock()
        assert client.post("/api/asnmap/lookup", json={"query": "nome;rm -rf"}).status_code == 422
        r = client.post("/api/asnmap/lookup", json={"query": TARGET})
        assert r.status_code == 200, r.text
        out = r.json()
        call = [c for c in pd.calls if c["tool"] == "asnmap"][-1]
        assert call["args"][1:] == ["-d", TARGET, "-json", "-silent"] and call["env"]["PDCP_API_KEY"] == SECRETS["PDCP_API_KEY"]
        assert SECRETS["PDCP_API_KEY"] not in " ".join(call["args"])
        assert out["count"] == 3 and out["asns"] == [64500, 64501] and out["invalid_lines"] == 2
        assert sf.list_scope() == []  # nunca adiciona sozinho
        s24 = next(s for s in out["suggestions"] if s["cidr"] == "203.0.113.0/24")
        assert s24["size"] == 256 and s24["scope_state"] == "fora do escopo" and s24["status"] == "sugerido"
        assert client.post(f"/api/asnmap/suggestions/{s24['id']}/accept", json={"responsible": "CISO Exemplo", "reference": "CH-1",
                                                                                "valid_until": "2099-12-31"}).status_code == 401
        h = {"X-Admin-Token": tok}
        assert client.post(f"/api/asnmap/suggestions/{s24['id']}/accept", json={}, headers=h).status_code == 422
        ok = client.post(f"/api/asnmap/suggestions/{s24['id']}/accept", json={"responsible": "CISO Exemplo", "reference": "CH-1",
                                                                              "valid_until": "2099-12-31"}, headers=h)
        assert ok.status_code == 200 and ok.json()["status"] == "adicionado"
        assert [x["domain"] for x in sf.list_scope()] == ["203.0.113.0/24"]
        other = next(s for s in out["suggestions"] if s["cidr"] == "192.0.2.0/24")
        assert client.post(f"/api/asnmap/suggestions/{other['id']}/dismiss").json()["status"] == "descartado"
        sug = {s["cidr"]: s for s in client.get("/api/asnmap/suggestions").json()["suggestions"]}
        assert sug["203.0.113.0/24"]["scope_state"] == "no escopo" and sug["192.0.2.0/24"]["status"] == "descartado"
        # agora o uncover aceita o ASN (faixa do ASN no escopo autorizado) e filtra pelos ranges
        r = client.post("/api/uncover/search", json={"target": "AS64500", "engines": ["shodan"]})
        assert r.status_code == 200 and r.json()["queries"] == {"shodan": "asn:AS64500"}
        assert all(x["ip"].startswith("203.0.113.") for x in r.json()["results"])


# ----------------------------------------------------------------------------- vulnx
def test_vulnx_parse_variants_lookup_cache_and_queue_badge(pd, monkeypatch):
    assert vulnx.cmd_vulnx(["CVE-2021-41773", "CVE-2023-46604"]) == ["--json", "--silent", "--disable-update-check", "id",
                                                                     "CVE-2021-41773,CVE-2023-46604"]
    one = vulnx.parse_vulnx(json.dumps(fake_pd4.VULNX["CVE-2021-41773"]))["results"]["CVE-2021-41773"]
    assert one["kev"] and one["ransomware"] and one["poc"] and one["template"] and one["epss"] == 0.94
    assert one["pocs"][0]["url"].startswith("https://") and set(one["pocs"][0]) == {"source", "url", "added_at"}
    arr = vulnx.parse_vulnx(json.dumps({"results": list(fake_pd4.VULNX.values()) + [{"cve_id": "não-é-cve"}]}))
    assert len(arr["results"]) == 3 and arr["invalid"] == 1
    jl = vulnx.parse_vulnx(json.dumps(fake_pd4.VULNX["CVE-2024-0002"]) + "\n{quebrado\n")
    assert list(jl["results"]) == ["CVE-2024-0002"] and jl["invalid"] == 1
    with TestClient(app) as client:
        assert client.get("/api/vulnx/cve/CVE-2021-41773").status_code == 403  # sem consultas externas
        monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "true")
        r = client.get("/api/vulnx/cve/CVE-2021-41773")
        assert r.status_code == 200 and r.json()["template"] is True and "template nuclei sim" in r.json()["explain"]
        assert "sem PDCP_API_KEY" in r.json()["notes"][0]
        n = len(pd.calls)
        assert client.get("/api/vulnx/cve/cve-2021-41773").json()["cached"] is True and len(pd.calls) == n
        assert client.get("/api/vulnx/cve/CVE-1999-0001").status_code == 404
        assert client.get("/api/vulnx/cve/abc").status_code == 422
    f = [af.prioritize(af._finding(TARGET, f"www.{TARGET}", 443, "vulnerabilidade", "CVE-2024-0002", "CVE-2024-0002", "banner", cve="CVE-2024-0002")),
         af.prioritize(af._finding(TARGET, f"mq.{TARGET}", 61616, "vulnerabilidade", "CVE-2023-46604", "CVE-2023-46604", "nuclei", cve="CVE-2023-46604"))]
    out = af.enrich(f, kev={})
    mq = next(x for x in out if x["cve"] == "CVE-2023-46604")
    assert mq["nuclei_template"] is True and mq["exploit_public"] and "vulnx (PoC pública)" in mq["exploit_sources"]
    assert mq["vulnx_explain"].startswith("vulnx: KEV sim") and mq["priority"] == 3
    low = next(x for x in out if x["cve"] == "CVE-2024-0002")
    assert low["nuclei_template"] is False and low["priority"] == 5
    monkeypatch.setenv("CTI_EXTERNAL_LOOKUPS", "false")
    assert vulnx.enrich_findings([{"cve": "CVE-2021-41773"}]) == {"skipped": True}


# ----------------------------------------------------------------------------- notify
def test_notify_off_by_default_and_never_sends_without_opt_in(pd):
    st = notify.status()
    assert st["settings"]["enabled"] is False and not any(st["settings"]["events"].values()) and not any(st["settings"]["channels"].values())
    assert notify.emit("critical_finding", [{"key": "x", "title": "teste"}])["status"] == "desligado"
    with TestClient(app) as client:
        assert client.post("/api/notify/settings", json={"enabled": True}).status_code == 422  # precisa de canal
        assert client.post("/api/notify/settings", json={"smtp_to": ["não-é-email"]}).status_code == 422
        assert client.post("/api/notify/settings", json={"enabled": True, "channels": {"teams": True}}).status_code == 200
        assert notify.emit("critical_finding", [{"key": "x", "title": "teste"}])["status"] == "desligado"  # evento ainda desligado
    assert not [c for c in pd.calls if c["tool"] == "notify"]


def test_notify_redaction_rate_limit_dedupe_and_test(pd):
    unlock()
    notify.save_settings({"enabled": True, "events": {"critical_finding": True, "sighting": True}, "channels": {"teams": True, "slack": True},
                          "rate_limit_per_hour": 2})
    items = [{"key": "f1", "title": "Exposição https://painel.exemplo-marca.com/login?token=abc123segredo", "asset": f"painel.{TARGET}", "port": 8443,
              "severity": "crítico", "label": "KEV", "evidence": "CORPO BRUTO COM password=Senha123", "tlp": "TLP:AMBER"},
             {"key": "f2", "title": "Item restrito", "asset": "interno", "severity": "crítico", "tlp": "TLP:RED"}]
    r = notify.emit("critical_finding", items, TARGET)
    assert r["status"] == "enviado", r
    call = [c for c in pd.calls if c["tool"] == "notify"][-1]
    argv = " ".join(call["args"])
    assert "-provider teams,slack" in argv and "-bulk" in argv
    for v in SECRETS.values():
        assert v not in argv
    files = call["files"]
    cfg = next(i for p, i in files.items() if p.endswith("provider-config.yaml"))
    msg = next(i for p, i in files.items() if p.endswith("mensagem.txt"))["content"]
    assert "segredo-teams-0003" in cfg["content"] and "teams_webhook_url" in cfg["content"]
    assert not chmod_ok(pdtools.work_dir()) or cfg["mode"] == 0o600
    assert "token=" not in msg and "abc123segredo" not in msg and "CORPO BRUTO" not in msg and "Senha123" not in msg
    assert "Item restrito" not in msg and "TLP:RED" in msg and "painel.exemplo-marca.com:8443" in msg
    assert not any(Path(p).exists() for p in files)
    assert notify.emit("critical_finding", items[:1])["status"] == "duplicado"
    assert notify.emit("sighting", [{"key": "s1", "title": "IOC avistado"}])["status"] == "enviado"
    assert notify.emit("sighting", [{"key": "s2", "title": "IOC avistado 2"}])["status"] == "suprimido (limite)"
    assert notify.emit("brand_high", [{"key": "b1", "title": "x"}])["status"] == "desligado"  # evento não ligado
    with TestClient(app) as client:
        t = client.post("/api/notify/test", json={"channels": ["teams"]}).json()
        assert t["status"] == "enviado" and t["channels"] == ["teams"]
        msgs = client.get("/api/notify/messages").json()["messages"]
        assert {m["status"] for m in msgs} >= {"enviado", "suprimido (limite)"}
        assert not any(v in json.dumps(msgs) for v in SECRETS.values())
        events = client.get("/api/active/audit").json()["events"]
        assert any(e["action"] == "notify: enviar teste" for e in events)
    pd.notify_code = 1
    out = notify.send_test(["slack"], "admin")
    assert out["status"] == "erro" and "segredo-exemplo-123" not in out["detail"]
    pd.missing.add("notify")
    assert notify.send_test(["slack"], "admin")["status"] == "não enviado"


def test_notify_webhook_policy_and_triggers(pd, monkeypatch):
    tok = unlock()
    vault.set_secret(tok, "NOTIFY_DISCORD_WEBHOOK", "http://127.0.0.1:8080/hook")
    notify.save_settings({"enabled": True, "events": {"critical_finding": True}, "channels": {"discord": True}})
    out = notify.send_test(["discord"], "admin")
    assert out["status"] == "erro" and "política de saída" in out["detail"] and "127.0.0.1" not in json.dumps(notify.messages(5))
    # gatilho: achado crítico NOVO em varredura (tlsx) → notify
    notify.save_settings({"channels": {"discord": False, "teams": True}})
    authorize()
    af.save_inventory("semente", TARGET, {f"vpn.{TARGET}": {"in_scope": True}})
    tlsx_posture.start(TARGET, admin_ok=True, confirm_active=True, confirm_target=TARGET, actor="admin", wait=True)
    sent = [m for m in notify.messages() if m["event"] == "critical_finding"]
    assert sent and "vencido" in sent[0]["preview"]
    n = len(sent)
    tlsx_posture.start(TARGET, admin_ok=True, confirm_active=True, confirm_target=TARGET, actor="admin", wait=True)
    assert len([m for m in notify.messages() if m["event"] == "critical_finding"]) == n  # persistente não notifica de novo
    assert [i["key"] for i in notify.brand_items([{"id": "a", "new": True, "severity": "alto", "title": "t"},
                                                  {"id": "b", "new": False, "severity": "alto"}, {"id": "c", "new": True, "severity": "médio"}], "notícias")] == ["notícias:a"]


# ----------------------------------------------------------------------------- permissões, painel e cofre
def test_permissions_vault_slots_and_dashboard_contract(pd, monkeypatch):
    from cti import auth
    for name in ("PDCP_API_KEY", "UNCOVER_CENSYS_CREDENTIALS", "NOTIFY_TEAMS_WEBHOOK", "NOTIFY_SMTP_CREDENTIALS"):
        assert name in vault.ALLOWED_SECRETS
    auth.create_user("ana.e4", "Frase-senha-analista-2026", "analista")
    monkeypatch.setenv("CTI_TEST_AUTO_LOGIN", "0")
    with TestClient(app) as an:
        tok = an.post("/api/auth/login", json={"username": "ana.e4", "password": "Frase-senha-analista-2026"}).json()["csrf_token"]
        h = {"X-CSRF-Token": tok}
        for path in ("/api/tlsx/scan", "/api/tlsx/settings", "/api/uncover/search", "/api/asnmap/lookup", "/api/asnmap/suggestions/x/accept",
                     "/api/vulnx/settings", "/api/notify/settings", "/api/notify/test"):
            assert an.post(path, json={"target": TARGET, "query": TARGET}, headers=h).status_code == 403, path
        for path in ("/api/pd/overview", "/api/tlsx/status", "/api/tlsx/findings", "/api/uncover/status", "/api/asnmap/suggestions",
                     "/api/vulnx/status", "/api/notify/status", "/api/notify/messages"):
            assert an.get(path).status_code == 200, path
    root = Path(__file__).resolve().parents[1]
    html = (root / "docs" / "CTI_v2.4.2_Dashboard_Completo.html").read_text(encoding="utf-8")
    import re
    from tests.test_html_dashboard import _norm, _routes
    routes = {(m, _norm(p)) for m, p in _routes()}
    body = re.search(r"const E4=\{(.*?)\};", html, re.S).group(1)
    pairs = re.findall(r"(\w+):'(GET|POST|DELETE|PUT) (/api/[^']+)'", body)
    assert pairs and not [(k, m, p) for k, m, p in pairs if (m, _norm(p)) not in routes]
    used = set(re.findall(r"e4\('(\w+)'", html))
    assert used == {k for k, _, _ in pairs}, used ^ {k for k, _, _ in pairs}
    for needle in ('id="pdtls"', 'id="pdnotify"', "template nuclei disponível", "visto por", "Enviar teste", "<option>PDCP_API_KEY</option>",
                   "<option>NOTIFY_TEAMS_WEBHOOK</option>", "Adicionar ao escopo"):
        assert needle in html, needle
    for button in ("tlScan", "tlLoad", "tlSettingsSave", "unSearch", "asLookup", "vxGo", "ntSave", "ntTest", "ntLoad"):
        assert f'id="{button}"' in html and f"$('{button}').onclick" in html, button


def test_cli_pd_status_lists_stage4_tools(pd, monkeypatch, capsys):
    import sys
    from cti.cli import main
    pd.missing.add("asnmap")
    monkeypatch.setattr(sys, "argv", ["cti", "pd-status", "--versao"])
    assert main() == 0
    out = capsys.readouterr().out
    assert "tlsx       instalado       1.2.3 /opt/pd/tlsx" in out and "asnmap     não encontrado" in out
    assert not any(c["tool"] == "tlsx" and "-l" in c["args"] for c in pd.calls)  # só -version, nenhum alvo
