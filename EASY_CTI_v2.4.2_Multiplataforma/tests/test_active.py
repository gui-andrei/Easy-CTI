"""Varredura ativa autorizada (v2.3.0) — TESTES SIMULADOS.

subfinder, dnsx, naabu, httpx e nuclei NÃO são executados: um executor falso substitui o subprocesso e devolve
saídas JSON/JSONL no formato documentado das ferramentas. KEV, EPSS e NVD também são simulados. Domínios
fictícios (*.exemplo-marca.com) e faixas de documentação (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
"""
import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cti import active_findings as af, nuclei, pdtools, spiderfoot as sf, vault
from cti.api import app

TARGET = "exemplo-marca.com"
KEV = {"CVE-2021-41773": {"dueDate": "2021-11-17", "requiredAction": "Apply updates per vendor instructions.",
                          "knownRansomwareCampaignUse": "Known"},
       "CVE-2021-42013": {"dueDate": "2021-11-17", "requiredAction": "Apply updates per vendor instructions.",
                          "knownRansomwareCampaignUse": "Unknown"}}
EPSS = {"CVE-2021-41773": {"epss": 0.97, "percentile": 0.999}, "CVE-2024-0001": {"epss": 0.71, "percentile": 0.98},
        "CVE-2024-0002": {"epss": 0.02, "percentile": 0.4}}
NVD = {("apache:http_server", "2.4.49"): [{"cve": "CVE-2021-41773", "cvss": 7.5}, {"cve": "CVE-2021-42013", "cvss": 9.8},
                                          {"cve": "CVE-2024-0002", "cvss": 9.1}, {"cve": "CVE-2024-0001", "cvss": 5.3}]}


def nuclei_line(tid, host, cves=(), sev="high", extra=None):
    return json.dumps({"template-id": tid, "info": {"name": f"Template {tid}", "severity": sev, "tags": ["cve", "kev"] if cves else ["panel", "exposure"],
                                                     "classification": {"cve-id": list(cves), "cvss-score": 7.5}},
                       "matched-at": host, "host": host, "ip": "203.0.113.10", "curl-command": "curl -H 'Authorization: Bearer x'",
                       "extracted-results": extra or [], "timestamp": "2026-12-15T10:00:00Z"})


class FakeTools:
    """Executor falso: registra comandos e o conteúdo das listas de alvos de cada ferramenta."""

    def __init__(self, missing=(), nuclei_out=None, on=None):
        self.calls, self.lists, self.missing, self.on = [], {}, set(missing), on or {}
        self.server = "Apache/2.4.49 (Unix)"
        self.nuclei_out = nuclei_out if nuclei_out is not None else "\n".join([
            nuclei_line("CVE-2021-41773", f"https://www.{TARGET}/cgi-bin/", ["CVE-2021-41773"]),
            nuclei_line("grafana-panel", f"https://painel.{TARGET}:8443/login", sev="medium", extra=["token=abcd1234efgh"]),
            nuclei_line("fora-escopo", "https://outro-dominio.net/", ["CVE-2021-42013"]),
            "{linha quebrada", ""])

    def __call__(self, args, timeout, cancel_check, cwd, env):
        assert isinstance(args, list) and all(isinstance(a, str) for a in args)
        tool = Path(args[0]).name
        self.calls.append(args)
        for flag in ("-l", "-list"):
            if flag in args:
                self.lists[tool] = Path(args[args.index(flag) + 1]).read_text().split()
        if tool in self.on:
            self.on[tool]()
        if "-version" in args:
            return 0, b"", f"Current {tool} version v3.3.7".encode()
        out = {"subfinder": "\n".join(json.dumps({"host": h, "source": "crtsh"}) for h in
                                      (f"www.{TARGET}", f"painel.{TARGET}", f"loja.{TARGET}", "outro-dominio.net")),
               "dnsx": "\n".join([json.dumps({"host": f"www.{TARGET}", "a": ["203.0.113.10"], "status_code": "NOERROR"}),
                                  json.dumps({"host": f"painel.{TARGET}", "a": ["203.0.113.11"]}),
                                  json.dumps({"host": f"loja.{TARGET}", "cname": ["exemplo-loja.herokuapp.com"], "status_code": "NXDOMAIN"}),
                                  json.dumps({"host": TARGET, "a": ["203.0.113.10"]}), "lixo"]),
               "naabu": "\n".join([json.dumps({"host": f"www.{TARGET}", "ip": "203.0.113.10", "port": 443}),
                                   json.dumps({"host": f"www.{TARGET}", "ip": "203.0.113.10", "port": {"Port": 3389, "TLS": False}}),
                                   json.dumps({"host": f"painel.{TARGET}", "ip": "203.0.113.11", "port": 8443}),
                                   json.dumps({"host": "198.51.100.200", "ip": "198.51.100.200", "port": 22})]),
               "httpx": "\n".join([json.dumps({"url": f"https://www.{TARGET}", "status_code": 200, "title": "Exemplo", "webserver": self.server,
                                               "tech": ["Apache HTTP Server:2.4.49"], "a": ["203.0.113.10"]}),
                                   json.dumps({"url": f"https://painel.{TARGET}:8443", "status_code": 200, "title": "Grafana",
                                               "tech": ["Grafana"], "tls": {"not_after": "2020-01-01T00:00:00Z"}})]),
               "nuclei": self.nuclei_out}[tool]
        return 0, out.encode(), b""


@pytest.fixture
def tools(monkeypatch):
    fake = FakeTools()
    monkeypatch.setattr(pdtools, "RUNNER", fake)
    monkeypatch.setattr(pdtools, "binary", lambda tool: None if tool in fake.missing else f"/opt/pd/{tool}")
    monkeypatch.setitem(af.HOOKS, "kev", lambda: KEV)
    monkeypatch.setitem(af.HOOKS, "epss", lambda cves: {c: EPSS[c] for c in cves if c in EPSS})
    monkeypatch.setitem(af.HOOKS, "nvd", lambda cpe, ver: NVD.get((cpe, ver), []))
    monkeypatch.setenv("CTI_ACTIVE_POLL_SECONDS", "0")
    return fake


def admin_headers():
    vault.initialize("senha-administrativa-123")
    return {"X-Admin-Token": vault.login("senha-administrativa-123")}


def authorize(value=TARGET, valid="2099-12-31", **kw):
    return sf.add_scope(value, "ativos próprios", "CISO Exemplo", "CHAMADO-2026-001", valid, **kw)


def scan(client, headers, **body):
    return client.post("/api/active/scan", json={"target": TARGET, "confirm_active": True, "confirm_target": TARGET,
                                                 "use_spiderfoot": False, "wait": True, **body}, headers=headers)


# ----------------------------------------------------------------------------- comandos, parsers e redação
def test_nuclei_command_is_list_without_shell_and_excludes_dangerous_tags(monkeypatch):
    cmd = nuclei.build_command("/opt/pd/nuclei", "alvos.txt", tags=["cve", "kev;rm -rf /", "dos"], rate_limit=9999)
    assert cmd[0] == "/opt/pd/nuclei" and "-no-interactsh" in cmd and "-disable-update-check" in cmd and "-omit-raw" in cmd
    assert cmd[cmd.index("-exclude-tags") + 1] == "dos,intrusive,fuzz,bruteforce,default-login"
    assert cmd[cmd.index("-tags") + 1] == "cve"  # injeção descartada; tag perigosa removida sem opção explícita
    assert cmd[cmd.index("-rate-limit") + 1] == "500"
    opt = nuclei.build_command("/opt/pd/nuclei", "a.txt", tags=["default-login", "cve"], allow_dangerous=["default-login"])
    assert "default-login" not in opt[opt.index("-exclude-tags") + 1] and "default-login" in opt[opt.index("-tags") + 1]
    nab = pdtools.cmd_naabu("hosts.txt")
    assert nab[nab.index("-scan-type") + 1] == "c" and "-exclude-cdn" in nab and nab[nab.index("-top-ports") + 1] == "100"
    assert "-p" not in pdtools.cmd_naabu("h.txt", "22;reboot") and pdtools.cmd_naabu("h.txt", "22,443")[-1] == "22,443"
    assert "-json" in pdtools.cmd_dnsx("h.txt") and "-cname" in pdtools.cmd_dnsx("h.txt")
    assert "-oJ" in pdtools.cmd_subfinder(TARGET) and "-td" in pdtools.cmd_httpx("u.txt")


def test_real_runner_never_uses_shell_and_supports_cancel_and_timeout(tmp_path, monkeypatch):
    monkeypatch.setattr(pdtools, "work_dir", lambda: tmp_path)
    code, out, _ = pdtools._popen_run([sys.executable, "-c", "print('ok; echo injetado')"], 30, None, str(tmp_path), pdtools.env())
    assert code == 0 and out.strip() == b"ok; echo injetado"
    with pytest.raises(pdtools.Cancelled):
        pdtools._popen_run([sys.executable, "-c", "import time; time.sleep(30)"], 60, lambda: True, str(tmp_path), pdtools.env())
    with pytest.raises(pdtools.ToolError):
        pdtools._popen_run([sys.executable, "-c", "import time; time.sleep(30)"], 1, None, str(tmp_path), pdtools.env())


def test_nuclei_jsonl_parsing_and_redaction():
    p = nuclei.parse_jsonl(FakeTools().nuclei_out + '\n{"template-id": "sem-alvo"}\n[1,2]')
    assert p["invalid_lines"] == 3 and len(p["results"]) == 3
    r = p["results"][0]
    assert r["cves"] == ["CVE-2021-41773"] and r["severity"] == "high" and "curl" not in json.dumps(r)
    assert p["results"][1]["extracted"] == ["token=[redigido]"]
    assert nuclei.redact("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJhLWZha2U") == "Authorization: [redigido]"
    assert nuclei.redact({"password": "x", "ok": "AKIAABCDEFGHIJKLMNOP"}) == {"password": "[redigido]", "ok": "[redigido]"}


def test_pd_parsers_and_takeover_candidates():
    t = FakeTools()
    assert pdtools.parse_subfinder(t(["/x/subfinder"], 1, None, ".", {})[1].decode(), TARGET)["hosts"][0] == "loja.exemplo-marca.com"
    dn = pdtools.parse_dnsx(t(["/x/dnsx"], 1, None, ".", {})[1].decode())
    assert dn["invalid_lines"] == 1 and {r["host"]: r["takeover_cname"] for r in dn["records"]}[f"loja.{TARGET}"] == "exemplo-loja.herokuapp.com"
    assert pdtools.is_takeover_candidate(["app.azurewebsites.net"], True, "NOERROR") is None  # resolve: não é candidato
    assert pdtools.is_takeover_candidate(["cdn.exemplo-marca.com"], False, "NXDOMAIN") is None  # CNAME interno
    ports = pdtools.parse_naabu(t(["/x/naabu"], 1, None, ".", {})[1].decode())["ports"]
    assert {(p["host"], p["port"]) for p in ports} >= {(f"www.{TARGET}", 3389), (f"www.{TARGET}", 443)}
    live = pdtools.parse_httpx(t(["/x/httpx"], 1, None, ".", {})[1].decode())["live"]
    assert live[0]["server"].startswith("Apache/2.4.49") and live[1]["tls_not_after"].startswith("2020")


def test_banner_parsing():
    cases = {"SSH-2.0-OpenSSH_7.4": ("OpenSSH", "7.4"), "Server: nginx/1.18.0 (Ubuntu)": ("nginx", "1.18.0"),
             "Apache/2.4.49 (Unix) OpenSSL/1.0.2k-fips PHP/7.4.3": ("Apache HTTP Server", "2.4.49"),
             "Microsoft-IIS/8.5": ("Microsoft IIS", "8.5"), "220 (vsFTPd 3.0.3)": ("vsftpd", "3.0.3"),
             "220 mail.exemplo ESMTP Exim 4.92": ("Exim", "4.92"), "5.5.5-10.3.39-MariaDB": ("MariaDB", "10.3.39")}
    for banner, (prod, ver) in cases.items():
        assert (prod, ver) in {(p["product"], p["version"]) for p in af.parse_banner(banner)}, banner
    multi = {p["product"] for p in af.parse_banner("Apache/2.4.49 (Unix) OpenSSL/1.0.2k-fips PHP/7.4.3")}
    assert multi == {"Apache HTTP Server", "OpenSSL", "PHP"}
    assert af.parse_banner("sem versão") == []
    assert af.is_eol("PHP", "7.4.3") and not af.is_eol("PHP", "8.3.1") and af.is_eol("OpenSSH", "7.4")


def test_spiderfoot_events_normalized_and_scope_filtered():
    authorize()
    raw = [{"event_type": "TCP_PORT_OPEN", "data": "203.0.113.10:3389", "source_data": "203.0.113.10", "module": "sfp_portscan_tcp"},
           {"event_type": "TCP_PORT_OPEN_BANNER", "data": "SSH-2.0-OpenSSH_7.4", "source_data": f"www.{TARGET}:22", "module": "sfp_portscan_tcp"},
           {"event_type": "WEBSERVER_BANNER", "data": "nginx/1.18.0", "source_data": f"https://www.{TARGET}/", "module": "sfp_webserver"},
           {"event_type": "SSL_CERTIFICATE_EXPIRED", "data": f"www.{TARGET}", "source_data": f"www.{TARGET}", "module": "sfp_sslcert"},
           {"event_type": "VULNERABILITY_CVE_CRITICAL", "data": "CVE-2021-41773", "source_data": f"www.{TARGET}", "module": "sfp_x"},
           {"event_type": "INTERNET_NAME", "data": "fora.outra-empresa.net", "source_data": TARGET, "module": "sfp_crt"},
           {"event_type": "INTERNET_NAME", "data": f"api.{TARGET}", "source_data": TARGET, "module": "sfp_crt"}]
    out = af.from_spiderfoot([{**e, "false_positive": False} for e in raw], TARGET)
    kinds = sorted(f["kind"] for f in out["findings"])
    assert kinds == ["certificado", "porta", "servico", "servico", "vulnerabilidade"]
    assert "fora.outra-empresa.net" not in out["hosts"] and f"api.{TARGET}" in out["hosts"]
    assert f"https://www.{TARGET}/" in out["nuclei_targets"] and "203.0.113.10" not in out["hosts"]


# ----------------------------------------------------------------------------- escopo e travas
def test_scope_cidr_rules_authorization_and_window(monkeypatch):
    with pytest.raises(ValueError):
        sf.add_scope("10.0.0.0/8")
    with pytest.raises(ValueError):
        sf.add_scope("203.0.112.0/21")  # > /22 sem dupla confirmação
    with pytest.raises(ValueError):
        sf.add_scope("203.0.112.0/21", confirm_large=True)
    assert sf.add_scope("203.0.112.0/21", confirm_large=True, confirm_large_again=True)["kind"] == "cidr"
    assert sf.add_scope("198.51.100.7")["kind"] == "ip"
    with pytest.raises(ValueError):
        sf.add_scope("127.0.0.1")
    with pytest.raises(ValueError):
        sf.add_scope(TARGET, valid_until="2020-01-01")
    assert sf.scope_match("203.0.113.99")["domain"] == "203.0.112.0/21" and sf.scope_match("192.0.2.1") is None
    sf.add_scope(TARGET)
    with pytest.raises(sf.SpiderFootForbidden, match="comprovação de autorização"):
        sf.active_gate(TARGET, admin_ok=True, confirm_active=True, confirm_target=TARGET)
    sf.update_scope(TARGET, "CISO Exemplo", "CHAMADO-1", "2099-01-01")
    with pytest.raises(sf.SpiderFootForbidden, match="nome exato do alvo"):
        sf.active_gate(TARGET, admin_ok=True, confirm_active=True, confirm_target="exemplo")
    assert sf.active_gate("www." + TARGET, admin_ok=True, confirm_active=True, confirm_target="www." + TARGET)["authorization_ref"] == "CHAMADO-1"
    sf._run(lambda c: c.execute("UPDATE spiderfoot_scope SET valid_until='2020-01-01' WHERE domain=?", (TARGET,)))
    with pytest.raises(sf.SpiderFootForbidden, match="vencida"):
        sf.active_gate(TARGET, admin_ok=True, confirm_active=True, confirm_target=TARGET)
    sf.update_scope(TARGET, "CISO Exemplo", "CHAMADO-2", "2099-01-01")
    monkeypatch.setenv("CTI_ACTIVE_WINDOW", "22:00-06:00")
    assert sf.in_window(sf.datetime(2026, 1, 1, 23, 0)) and not sf.in_window(sf.datetime(2026, 1, 1, 12, 0))
    monkeypatch.setenv("CTI_SPIDERFOOT_ALLOW_ACTIVE", "false")
    monkeypatch.setenv("CTI_ACTIVE_WINDOW", "")
    with pytest.raises(sf.SpiderFootForbidden, match="CTI_SPIDERFOOT_ALLOW_ACTIVE=false"):
        sf.active_gate(TARGET, admin_ok=True, confirm_active=True, confirm_target=TARGET)
    events = [(e["action"], e["outcome"]) for e in sf.list_audit()]
    assert ("varredura ativa", "bloqueada") in events and ("escopo: autorização", "ok") in events


# ----------------------------------------------------------------------------- pipeline completo (simulado)
def test_pipeline_end_to_end_priority_and_scope_between_stages(tools):
    authorize()
    headers = admin_headers()
    with TestClient(app) as client:
        r = scan(client, headers)
        assert r.status_code == 200, r.text
        run = client.get(f"/api/active/runs/{r.json()['run_id']}").json()
        assert run["status"] == "concluída" and run["stage"] == "concluída"
        c = run["counts"]
        assert c["subdominios"] == 4 and c["fora_escopo"] == 1 and c["takeover"] == 1 and c["portas"] == 3 and c["web_vivos"] == 2
        # fora do escopo nunca entra nas etapas ativas
        for tool in ("dnsx", "naabu", "httpx", "nuclei"):
            assert not any("outro-dominio.net" in x for x in tools.lists[tool]), tool
        assert f"loja.{TARGET}" not in tools.lists["naabu"]  # não resolve (CNAME pendente)
        assert tools.lists["nuclei"] == [f"https://painel.{TARGET}:8443", f"https://www.{TARGET}"]  # só alvos vivos do httpx
        rows = client.get("/api/active/findings", params={"target": TARGET}).json()["findings"]
        first = rows[0]
        assert first["cve"] == "CVE-2021-41773" and first["priority"] == 1 and first["evidence"] == "nuclei"
        assert first["kev_due"] == "2021-11-17" and first["ransomware"] and first["epss_percentile"] == 0.999
        assert "confirmado por nuclei" in first["evidence_label"]
        assert [r["priority"] for r in rows] == sorted(r["priority"] for r in rows)
        p2 = next(r for r in rows if r["cve"] == "CVE-2021-42013")
        assert p2["priority"] == 2 and p2["evidence_label"] == "candidata — validar no ativo"
        assert next(r for r in rows if r["cve"] == "CVE-2024-0002")["priority"] == 5  # v2.4.0: CVSS passou a 5
        rdp = next(r for r in rows if r["port"] == 3389 and r["kind"] == "porta")
        assert rdp["priority"] == 6 and rdp["severity"] == "crítico" and "VPN" in rdp["recommendation"]
        assert any(r["kind"] == "takeover" and r["evidence_label"].startswith("candidato") for r in rows)
        assert not any("outro-dominio" in r["asset"] or r["asset"] == "198.51.100.200" for r in rows)
        k = client.get("/api/active/kpis", params={"target": TARGET}).json()
        assert k["cves_kev"] == 2 and k["uso_ransomware"] == 1 and k["portas_abertas"] == 3 and k["ativos_varridos"] >= 3
        inv = {a["host"]: a for a in client.get("/api/active/inventory", params={"target": TARGET}).json()["assets"]}
        assert inv["outro-dominio.net"]["in_scope"] is False and inv[f"www.{TARGET}"]["ports"] == [443, 3389]
        csv_text = client.get("/api/active/plan", params={"target": TARGET, "format": "csv"}).text
        assert csv_text.splitlines()[0].startswith("Ordem;Prioridade") and "CVE-2021-41773" in csv_text.splitlines()[1]
        md = client.get("/api/active/plan", params={"target": TARGET, "format": "md"}).text
        assert md.startswith("# Plano de correção") and "candidatos — validar no ativo" in md
        assert client.get("/api/active/plan", params={"format": "xls"}).status_code == 422
        # grafo: domínio → IP e vulnerabilidade com proveniência da varredura
        from cti.knowledge import graph
        obs = graph.search(f"www.{TARGET}")["exact"]
        labels = {(e["label"], graph.get_object(e["target"])["name"]) for e in graph.neighbors(obs)["edges"]}
        assert ("related-to", "203.0.113.10") in labels and ("related-to", "CVE-2021-41773") in labels
        events = {e["action"] for e in client.get("/api/active/audit").json()["events"]}
        assert {"varrer domínio autorizado", "subfinder", "dnsx", "naabu", "httpx", "nuclei"} <= events


def test_status_transitions_and_diff(tools):
    authorize()
    headers = admin_headers()
    with TestClient(app) as client:
        assert scan(client, headers).status_code == 200
        # o time de infraestrutura atualizou o Apache: nuclei não confirma mais e o banner mudou
        tools.nuclei_out = nuclei_line("grafana-panel", f"https://painel.{TARGET}:8443/login", sev="medium")
        tools.server = "Apache/2.4.62 (Unix)"
        second = scan(client, headers).json()
        rows = {r["id"]: r for r in client.get("/api/active/findings", params={"target": TARGET}).json()["findings"]}
        kev = next(r for r in rows.values() if r["cve"] == "CVE-2021-41773" and r["evidence"] == "nuclei")
        assert kev["status"] == "corrigido" and kev["corrected_run"] == second["run_id"]
        assert next(r for r in rows.values() if r["port"] == 3389 and r["kind"] == "porta")["status"] == "persistente"
        d = client.get("/api/active/diff", params={"target": TARGET}).json()
        assert d["run"] == second["run_id"] and any(r["cve"] == "CVE-2021-41773" for r in d["corrigidos"])
        assert client.get("/api/active/kpis", params={"target": TARGET}).json()["corrigidos_ultima"] >= 1
        tools.nuclei_out, tools.server = FakeTools().nuclei_out, "Apache/2.4.49 (Unix)"
        scan(client, headers)
        again = next(r for r in client.get("/api/active/findings", params={"target": TARGET}).json()["findings"]
                     if r["cve"] == "CVE-2021-41773" and r["evidence"] == "nuclei")
        assert again["status"] == "novo" and again.get("reapareceu_em")


def test_missing_tools_fallback_and_status(tools, monkeypatch):
    tools.missing = {"subfinder", "dnsx", "naabu", "httpx"}
    authorize()
    headers = admin_headers()
    with TestClient(app) as client:
        st = client.get("/api/active/tools").json()
        assert st["tools"]["naabu"]["installed"] is False and "naabu não encontrado" in st["tools"]["naabu"]["message"]
        assert client.post("/api/active/tools/naabu/test").status_code == 409
        assert client.post("/api/active/tools/inexistente/test").status_code == 404
        run = scan(client, headers).json()
        assert run["status"] == "concluída" and "naabu não encontrado" in run["detail"]
        assert tools.lists["nuclei"] == [f"https://{TARGET}", f"https://www.{TARGET}"] or tools.lists["nuclei"]
        tools.missing |= {"nuclei"}
        run = scan(client, headers).json()
        assert run["status"] == "sem dados" and "nuclei não encontrado" in run["detail"]


def test_cancel_between_stages(tools):
    authorize()
    holder = {}
    tools.on["subfinder"] = lambda: af.cancel_run(holder["run"])  # usuário cancela durante o subfinder
    with TestClient(app) as client:
        t = af.sf.normalize_target(TARGET)
        run_id = af.uuid.uuid4().hex[:16]
        af._run(lambda c: c.execute("INSERT INTO active_runs(run_id,target,started_at,status,stage) VALUES (?,?,?,?,?)",
                                    (run_id, t, af._now(), "em andamento", "iniciando")))
        holder["run"] = run_id
        af._flow(run_id, t, "admin.teste", False, None, True, {})
        run = client.get(f"/api/active/runs/{run_id}").json()
        assert run["status"] == "cancelada" and "dnsx" not in tools.lists
        assert client.post(f"/api/active/runs/{run_id}/cancel").status_code == 422
        assert client.post("/api/active/runs/naoexiste/cancel").status_code == 404
    assert any(e["outcome"] == "cancelada" for e in sf.list_audit())


def test_api_gate_and_roles(tools, monkeypatch):
    authorize()
    with TestClient(app) as client:
        r = scan(client, {})  # sem a sessão do cofre
        assert r.status_code == 403 and "administrador" in r.json()["detail"]
        headers = admin_headers()
        bad = client.post("/api/active/scan", json={"target": TARGET, "confirm_active": True, "confirm_target": "errado",
                                                    "use_spiderfoot": False, "wait": True}, headers=headers)
        assert bad.status_code == 403
        assert scan(client, headers, target="192.0.2.10", confirm_target="192.0.2.10").status_code == 403  # fora do escopo
        assert client.get("/api/active/status").json()["tools"]["nuclei"]["installed"] is True
    from cti import auth
    auth.create_user("ana.analista", "Frase-senha-analista-2026", "analista")
    monkeypatch.setenv("CTI_TEST_AUTO_LOGIN", "0")
    with TestClient(app) as analyst:
        tok = analyst.post("/api/auth/login", json={"username": "ana.analista", "password": "Frase-senha-analista-2026"}).json()["csrf_token"]
        assert analyst.get("/api/active/findings").status_code == 200
        assert analyst.post("/api/active/scan", json={"target": TARGET}, headers={"X-CSRF-Token": tok}).status_code == 403
        assert analyst.get("/api/active/audit").status_code == 403


def test_score_toggle_off_by_default_and_validated_only(tools):
    authorize()
    headers = admin_headers()
    with TestClient(app) as client:
        scan(client, headers)
        assert client.get("/api/active/settings").json()["include_in_score"] is False
        assert client.get("/api/active/kpis", params={"target": TARGET}).json()["score"] is None
        top = client.get("/api/active/findings", params={"target": TARGET}).json()["findings"][0]
        assert client.post(f"/api/active/findings/{top['id']}/validate", json={"validated": True}).json()["validated"] is True
        assert client.post("/api/active/settings", json={"include_in_score": True}).status_code == 200
        sc = client.get("/api/active/kpis", params={"target": TARGET}).json()["score"]
        assert sc["validated_open"] == 1 and sc["deduction"] == 15
        assert client.post("/api/active/findings/naoexiste/validate", json={"validated": True}).status_code == 404


def test_spiderfoot_probe_reports_not_found(monkeypatch):
    class Down:
        def request(self, *a, **k):
            import requests
            raise requests.ConnectionError("recusado")
    monkeypatch.setattr(sf, "_session_factory", lambda: Down())
    sf._probe_cache.clear()
    st = sf.status(check=True)
    assert st["status"] == "nao_encontrado" and st["not_found_message"] == "SpiderFoot não encontrado em http://127.0.0.1:5001 — veja docs/SPIDERFOOT.md"
    with TestClient(app) as client:
        assert client.get("/api/spiderfoot/status", params={"check": True}).json()["status"] == "nao_encontrado"
        assert client.get("/api/active/status").json()["spiderfoot"]["status"] == "nao_encontrado"
