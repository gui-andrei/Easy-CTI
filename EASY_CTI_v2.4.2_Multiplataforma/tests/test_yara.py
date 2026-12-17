"""Regras YARA (v2.3.0): geração por tipo de IOC, escape, filtro de genéricos, agregação por família no grafo, metadados,
nomes, validação (yara-python e binário SIMULADOS + verificador básico), biblioteca, API e contrato do dashboard.

O YARA não está instalado no ambiente de construção: os testes de compilação usam módulo/subprocesso SIMULADOS."""
import re
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cti import db, ransomware_live as rl, yara_rules as yr
from cti.api import app
from cti.knowledge.populate import from_investigation
from cti.knowledge.store import kb

SHA = "a" * 64
MD5 = "b" * 32
ROOT = Path(__file__).resolve().parents[1]
DASHBOARD = ROOT / "docs" / "CTI_v2.4.2_Dashboard_Completo.html"


@pytest.fixture(autouse=True)
def no_yara(monkeypatch):
    """Sem yara-python e sem binários: força o verificador básico, salvo quando o teste simula o contrário."""
    monkeypatch.setattr(yr, "HOOKS", {"yara_module": None, "which": lambda name: None})


def investigated():
    ev = {"malwarebazaar": {"status": "ok", "data": {"samples": [
        {"signature": "MalwareExemplo", "sha256_hash": SHA, "md5_hash": MD5, "file_size": 73802, "first_seen": "2026-12-01 10:00:00",
         "yara_rules": [{"rule_name": "win_exemplo_auto", "author": "Analista Fictício", "description": "detecção fictícia"}]}]}},
          "threatfox": {"status": "ok", "data": {"iocs": [{"malware": "MalwareExemplo", "confidence": 90}]}}}
    iid = db.save_investigation(SHA, "sha256", 80, "alto", "resumo", ev)
    with kb() as s:
        res = from_investigation(s, iid, "2026-12-15T10:00:00+00:00", "sha256", SHA, ev)
        mal = s.find_named(("malware",), "MalwareExemplo")
        dom = s.observable("domain", "c2-exemplo-ficticio.net", origin="cti")
        rid = s.report(("teste", "c2"), "Relatório fictício de C2", "cti")
        s.relate(dom, "related-to", mal, rid, 70, "C2 fictício", "cti")
    return res, mal


def test_hash_rule_uses_hash_module_and_filesize_from_malwarebazaar():
    investigated()
    out = yr.generate([SHA.upper()], author="ana.analista")
    t = out["text"]
    assert t.startswith(yr.HEADER) and 'import "hash"' in t
    assert f'hash.sha256(0, filesize) == "{SHA}"' in t and "filesize == 73802" in t
    assert out["references"]["malwarebazaar"][0]["rule_name"] == "win_exemplo_auto"  # só o nome; conteúdo não é inventado
    assert "win_exemplo_auto" not in t
    no_size = yr.generate([SHA], options={"filesize": False})["text"]
    assert "filesize ==" not in no_size
    md5 = yr.generate([MD5])["text"]
    assert f'hash.md5(0, filesize) == "{MD5}"' in md5
    assert yr.validate(t)["ok"] and yr.validate(t)["engine"] == "basica"


def test_network_iocs_become_strings_refanged_and_url_split():
    out = yr.generate(["evil-exemplo[.]net", "hxxps://login.exemplo-falso.com/conta/entrar?x=1", "203.0.113.45",
                       "cobranca@exemplo-falso.com"], options={"nocase": True, "wide": True})
    t = out["text"]
    assert '"evil-exemplo.net" ascii wide nocase' in t
    assert '"https://login.exemplo-falso.com/conta/entrar?x=1"' in t and '"login.exemplo-falso.com"' in t and '"/conta/entrar?x=1"' in t
    assert '"203.0.113.45" ascii wide' in t and '"cobranca@exemplo-falso.com"' in t
    assert "any of them" in t and 'import "hash"' not in t
    assert "[.]" not in t and "hxxp" not in t
    plain = yr.generate(["evil-exemplo.net"], options={"nocase": False, "wide": False})["text"]
    assert '"evil-exemplo.net" ascii\n' in plain


def test_escaping_quotes_backslashes_and_non_ascii():
    assert yr.escape('a"b\\c') == 'a\\"b\\\\c'
    assert yr.escape("ação") == "a\\xc3\\xa7\\xc3\\xa3o"
    assert yr.escape("x\ny\t") == "x\\ny\\t"
    rule = yr.build_rule("t", [{"type": "url", "value": 'https://exemplo-falso.com/a"b\\c'}], {"author": 'Ana "A"'}, {})
    assert 'author = "Ana \\"A\\""' in rule and '"https://exemplo-falso.com/a\\"b\\\\c"' in rule
    assert yr.basic_check(yr.assemble([rule]))["ok"]


def test_generic_iocs_are_skipped_with_warning():
    out = yr.generate(["google.com", "www.microsoft.com", "10.0.0.5", "127.0.0.1", "a.io", "evil-exemplo.net"])
    skipped = {s["value"]: s["reason"] for s in out["skipped"]}
    assert set(skipped) == {"google.com", "www.microsoft.com", "10.0.0.5", "127.0.0.1", "a.io"}
    assert "privado" in skipped["10.0.0.5"] and "menos de 6" in skipped["a.io"]
    assert any("google.com" in w for w in out["warnings"]) and '"evil-exemplo.net"' in out["text"]
    with pytest.raises(ValueError):
        yr.classify("CVE-2024-3400")
    assert yr.generate(["google.com"])["ok"] is False


def test_family_rule_aggregates_graph_observables():
    _, mal = investigated()
    out = yr.generate(object_id=mal, author="ana.analista")
    t = out["text"]
    assert len(out["rules"]) == 1 and out["rules"][0]["name"] == "CTI_MalwareExemplo"
    assert f'hash.sha256(0, filesize) == "{SHA}"' in t and '"c2-exemplo-ficticio.net"' in t
    assert re.search(r"condition:\s*\(filesize == 73802 and hash\.sha256.*\n\s*or any of them", t)
    ref = re.search(r'reference = "([^"]*)"', t).group(1)
    assert ref and ref != "CTI — investigação local" and "MalwareBazaar" in ref  # reference = relatórios de origem no grafo
    per_ioc = yr.generate(object_id=mal, options={"single": False})
    assert len(per_ioc["rules"]) == 2 and yr.basic_check(per_ioc["text"])["ok"]


def test_group_rule_includes_third_party_reference_unmodified(monkeypatch):
    investigated()
    third = 'rule grupoexemplo_ref { strings: $a = "nota de resgate" condition: $a }'
    monkeypatch.setattr(rl, "_get", lambda *a, **k: [{"name": "grupoexemplo.yar", "content": third, "author": "ransomware.live"}])
    monkeypatch.setattr(rl, "current_mode", lambda: ("pro", "teste"))
    monkeypatch.setattr(rl, "_key", lambda: "chave-simulada")
    out = yr.generate(["evil-exemplo.net"], group="grupoexemplo")
    ref = out["references"]["third_party"][0]
    assert ref["text"] == third and "sem modificação" in ref["license_note"] and ref["source"].endswith("/yara/grupoexemplo")
    assert third not in out["text"]  # referência à parte, nunca mesclada na regra gerada
    monkeypatch.setattr(rl, "current_mode", lambda: ("v2", "sem chave"))
    out2 = yr.generate(["evil-exemplo.net"], group="grupoexemplo")
    assert out2["references"]["third_party"] == [] and any("indisponíveis" in w for w in out2["warnings"])


def test_metadata_and_name_sanitization():
    out = yr.generate(["evil-exemplo.net"], author="ana.analista")
    t = out["text"]
    for key in ("author = \"ana.analista\"", "date = ", "description = ", "reference = ", "tlp = \"TLP:AMBER\"", "confidence = ",
                "ioc_type = \"domain\"", "cti_version = \"2.4.2\""):
        assert key in t
    assert yr.sanitize_name("evil-exemplo.net/x y") == "CTI_evil_exemplo_net_x_y"
    assert yr.sanitize_name("CTI_já") == "CTI_j"
    assert re.fullmatch(r"CTI_[A-Za-z0-9_]{1,124}", yr.sanitize_name("1" * 300))
    assert out["rules"][0]["name"] == "CTI_evil_exemplo_net"


def test_basic_checker_catches_common_errors():
    ok = 'import "hash"\nrule CTI_a { meta: a = "x" strings: $s = "abcdef" ascii condition: $s or hash.md5(0, filesize) == "x" }'
    assert yr.basic_check(ok)["ok"]
    bad = {
        "rule CTI_a { strings: $s = \"abcdef\" condition: $t }": "não declarada",
        "rule CTI_a { strings: $s = \"abcdef\" $u = \"zzzzzz\" condition: $s }": "não usada",
        "rule CTI_a { condition: hash.md5(0, filesize) == \"x\" }": "sem import",
        "rule CTI_a { strings: $s = \"abcdef\" }": "condition ausente",
        "rule CTI_a { condition: true ": "desbalanceadas",
        "rule CTI_a { condition: true }\nrule CTI_a { condition: true }": "duplicada",
        "rule CTI_a { condition: them }": "sem seção strings",
        "rule CTI_a { strings: $s = \"abcdef\" bogus condition: $s }": "modificador desconhecido",
    }
    for text, msg in bad.items():
        res = yr.basic_check(text)
        assert not res["ok"] and any(msg in e for e in res["errors"]), (text, res)
    assert yr.basic_check('import "pe"\nrule CTI_b { condition: true }')["warnings"]


def test_validation_engines_yara_python_and_binary_simulated(monkeypatch, tmp_path):
    class FakeYara:  # yara-python SIMULADO
        calls = []

        @staticmethod
        def compile(source):
            FakeYara.calls.append(source)
            if "ERRO" in source:
                raise RuntimeError("line 1: syntax error")

    monkeypatch.setattr(yr, "HOOKS", {"yara_module": FakeYara, "which": lambda n: None})
    assert yr.validate("rule CTI_a { condition: true }")["engine"] == "yara-python"
    bad = yr.validate("rule CTI_a { condition: ERRO }")
    assert not bad["ok"] and "syntax error" in bad["errors"][0]
    seen = {}

    def fake_run(args, **kw):  # yarac SIMULADO
        seen.update(args=args, kw=kw)
        assert Path(args[1]).read_text(encoding="utf-8").startswith("rule")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(yr, "HOOKS", {"yara_module": None, "which": lambda n: "/opt/simulado/yarac" if n == "yarac" else None,
                                      "run": fake_run})
    res = yr.validate("rule CTI_a { condition: true }")
    assert res["ok"] and res["engine"] == "yarac" and seen["kw"]["shell"] is False and isinstance(seen["args"], list)
    assert not Path(seen["args"][1]).exists()  # arquivo temporário removido
    monkeypatch.setattr(yr, "HOOKS", {"yara_module": None, "which": lambda n: None})
    assert yr.validate("rule CTI_a { condition: true }")["status"].startswith("validação básica (YARA não instalado)")


def test_library_save_links_graph_and_export():
    _, mal = investigated()
    gen = yr.generate(object_id=mal, author="ana.analista")
    saved = yr.save_rule(gen["rules"][0]["name"], gen["text"], author="ana.analista", source_kind="malware", source_ref=mal,
                         iocs=gen["items"])
    assert saved["indicator_id"].startswith("indicator--") and saved["validation"]["ok"]
    from cti.knowledge import graph
    nb = graph.neighbors(saved["indicator_id"])
    labels = {e["label"] for e in nb["edges"]}
    assert {"based-on", "indicates"} <= labels
    assert graph.provenance(saved["indicator_id"])["sources"]
    with pytest.raises(ValueError):
        yr.save_rule("x", "rule CTI_x { condition: $a }")
    with pytest.raises(PermissionError):
        yr.delete_rule(saved["id"], "outro.usuario", False)
    exp = yr.export_all(yr.list_rules())
    assert exp.count(yr.HEADER) == 1 and exp.count('import "hash"') == 1 and yr.basic_check(exp)["ok"]


def test_yara_api_status_codes():
    investigated()
    with TestClient(app) as client:
        assert client.post("/api/yara/generate", json={}).status_code == 422
        assert client.post("/api/yara/generate", json={"iocs": ["google.com"]}).status_code == 422
        g = client.post("/api/yara/generate", json={"iocs": [SHA, "evil-exemplo.net"]})
        assert g.status_code == 200 and g.json()["ok"] and "author = \"admin.teste\"" in g.json()["text"]
        assert client.post("/api/yara/generate", json={"object_id": "malware--00000000-0000-4000-8000-000000000000"}).status_code == 404
        v = client.post("/api/yara/validate", json={"rule": g.json()["text"]}).json()
        assert v["ok"] and v["engine"] == "basica"
        assert client.post("/api/yara/validate", json={"rule": "rule X { condition: $a }"}).json()["ok"] is False
        assert client.post("/api/yara/rules", json={"name": "x", "rule": "rule X { condition: $a }"}).status_code == 422
        s = client.post("/api/yara/rules", json={"name": g.json()["rules"][0]["name"], "rule": g.json()["text"], "iocs": [SHA]})
        assert s.status_code == 200
        rid = s.json()["id"]
        assert client.get("/api/yara/rules").json()["rules"][0]["id"] == rid
        assert client.get(f"/api/yara/rules/{rid}").status_code == 200
        exp = client.get("/api/yara/rules/export")
        assert exp.status_code == 200 and "attachment" in exp.headers.get("content-disposition", "")
        assert client.delete(f"/api/yara/rules/{rid}").status_code == 200
        assert client.get(f"/api/yara/rules/{rid}").status_code == 404
        assert client.get("/api/yara/rules/export").status_code == 404


def test_dashboard_yara_routes_and_buttons():
    html = DASHBOARD.read_text(encoding="utf-8")
    assert re.search(r"const YARA=\{(.*?)\};", html)  # rotas × API conferidas em test_html_dashboard (tabela YARA)
    for bid in ("yaraModal", "yaraText", "yaraValidate", "yaraCopy", "yaraDownload", "yaraSave", "yaraLibLoad", "yaraLibExport",
                "yaraBulk", "yaraBulkGo", "yaraOptFilesize", "yaraOptNocase", "yaraOptWide", "yaraOptSingle"):
        assert f'id="{bid}"' in html, bid
    assert html.count("data-yara=") >= 3  # botões no resultado do IOC, no painel do grafo e no perfil do grupo
    assert "🧬 Regras YARA" in html and "Gerar regra YARA" in html
