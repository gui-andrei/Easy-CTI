"""tlsx, uncover, asnmap, vulnx e notify SIMULADOS (etapa 4, sem rede e sem binários): um executor falso substitui o
subprocesso e devolve saídas JSON/JSONL no formato documentado das ferramentas — **não é validação real**. Registra os
argumentos, o ambiente e o conteúdo dos arquivos temporários no momento da chamada (para conferir que segredos nunca vão
na linha de comando e que os arquivos são 0600). Dados fictícios: *.exemplo-marca.com, example.com, faixas de
documentação (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) e ASNs de documentação (64496–64511, RFC 5398)."""
from __future__ import annotations

import json
import os
import stat
from pathlib import Path

T = "exemplo-marca.com"


def tlsx_records(target: str = T) -> list[dict]:
    return [
        {"host": f"www.{target}", "ip": "203.0.113.10", "port": "443", "probe_status": True, "tls_version": "tls12",
         "cipher": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "not_before": "2026-01-01T00:00:00Z", "not_after": "2026-12-20T00:00:00Z",
         "subject_cn": f"www.{target}", "subject_an": [f"www.{target}", target], "issuer_cn": "AC Exemplo R3", "self_signed": False,
         "mismatched": False, "expired": False, "version_enum": ["tls10", "tls11", "tls12"],
         "cipher_enum": [{"version": "tls10", "ciphers": {"weak": ["TLS_RSA_WITH_AES_128_CBC_SHA"], "insecure": ["TLS_RSA_WITH_3DES_EDE_CBC_SHA"]}}],
         "fingerprint_hash": {"sha256": "ab" * 32}},
        {"host": f"vpn.{target}", "ip": "203.0.113.20", "port": "443", "probe_status": True, "tls_version": "tls13",
         "cipher": "TLS_AES_256_GCM_SHA384", "not_after": "2025-11-30T00:00:00Z", "subject_cn": "vpn.local", "subject_an": ["vpn.local"],
         "issuer_cn": "vpn.local", "self_signed": True, "mismatched": True, "expired": True, "version_enum": ["tls12", "tls13"]},
        {"host": f"painel.{target}", "ip": "203.0.113.30", "port": "8443", "probe_status": True, "tls_version": "tls13",
         "not_after": "2027-06-01T00:00:00Z", "subject_cn": f"painel.{target}", "subject_an": [f"painel.{target}"], "issuer_cn": "AC Exemplo R3",
         "version_enum": ["tls12", "tls13"]},
        {"host": "fora-do-escopo.example.net", "ip": "198.51.100.99", "port": "443", "probe_status": True, "tls_version": "tls10",
         "self_signed": True},
        "{linha quebrada",
    ]


UNCOVER = [{"source": "shodan", "ip": "203.0.113.10", "port": 443, "host": f"www.{T}", "url": f"https://www.{T}"},
           {"source": "shodan", "ip": "203.0.113.20", "port": 3389, "host": f"vpn.{T}"},
           {"source": "censys", "ip": "203.0.113.10", "port": 8080, "host": f"www.{T}"},
           {"source": "fofa", "ip": "198.51.100.77", "port": 22, "host": "outro.example.net"},
           {"source": "fofa", "ip": "203.0.113.40", "port": 21, "host": ""}, "não é json"]
ASNMAP = [{"timestamp": "2026-12-16T08:00:00Z", "input": T, "as_number": "AS64500", "as_name": "EMPRESA-EXEMPLO-AS", "as_country": "BR",
           "as_range": ["203.0.113.0/24", "198.51.100.0/25"]},
          {"input": T, "as_number": "AS64501", "as_name": "EXEMPLO-TRANSITO", "as_country": "BR", "as_range": ["192.0.2.0/24", "faixa-invalida"]},
          "{"]
VULNX = {"CVE-2021-41773": {"cve_id": "CVE-2021-41773", "name": "Apache HTTP Server 2.4.49 - Path Traversal", "severity": "high",
                            "cvss_score": 7.5, "epss_score": 0.94, "epss_percentile": 0.999, "is_kev": True,
                            "kev": [{"added_date": "2021-11-03", "known_ransomware_campaign_use": "Known"}], "is_poc": True,
                            "pocs": [{"url": "https://github.com/exemplo/poc-cve-2021-41773", "source": "gh-nomi-sec", "added_at": "2021-10-06"}],
                            "is_template": True, "is_remote": True, "is_patch_available": True, "age_in_days": 1500},
         "CVE-2023-46604": {"cve_id": "CVE-2023-46604", "name": "Apache ActiveMQ - RCE", "severity": "critical", "cvss_score": 9.8,
                            "epss_score": 0.97, "is_kev": True, "is_poc": True, "pocs": [], "is_template": True},
         "CVE-2024-0002": {"cve_id": "CVE-2024-0002", "severity": "critical", "cvss_score": 9.1, "epss_score": 0.03, "is_kev": False,
                           "is_poc": False, "is_template": False}}


class FakePD4:
    """Executor falso compatível com ``pdtools.RUNNER(args, timeout, cancel_check, cwd, env)``."""

    def __init__(self, missing=(), tlsx=None, notify_code=0):
        self.calls: list[dict] = []
        self.missing = set(missing)
        self.tlsx = tlsx
        self.notify_code = notify_code

    def files_snapshot(self, args):
        snap = {}
        for a in args:
            p = Path(a)
            if a.startswith(os.sep) and p.is_file():
                st = p.stat()
                snap[a] = {"mode": stat.S_IMODE(st.st_mode), "dir_mode": stat.S_IMODE(p.parent.stat().st_mode), "content": p.read_text(encoding="utf-8")}
        return snap

    def __call__(self, args, timeout, cancel_check, cwd, env):
        assert isinstance(args, list) and all(isinstance(a, str) for a in args), "sempre lista de argumentos, sem shell"
        tool = Path(args[0]).name
        self.calls.append({"tool": tool, "args": list(args), "env": dict(env), "files": self.files_snapshot(args)})
        if tool in self.missing:
            raise FileNotFoundError(args[0])
        if "-version" in args or args[1:2] == ["version"]:
            return 0, b"", f"[INF] Current {tool} version v1.2.3 (simulado)".encode()
        if tool == "tlsx":
            hosts = set(Path(args[args.index("-l") + 1]).read_text().split())
            rows = [r for r in (self.tlsx if self.tlsx is not None else tlsx_records()) if isinstance(r, str) or r["host"] in hosts or "fora" in r["host"]]
        elif tool == "uncover":
            rows = UNCOVER
        elif tool == "asnmap":
            rows = ASNMAP
        elif tool == "vulnx":
            cves = args[-1].split(",")
            found = [VULNX[c] for c in cves if c in VULNX]
            out = json.dumps(found[0] if len(cves) == 1 and found else found)
            return 0, out.encode(), b""
        elif tool == "notify":
            return self.notify_code, b"", (b"[ERR] webhook recusou: token=segredo-exemplo-123" if self.notify_code else b"")
        else:
            rows = []
        return 0, "\n".join(r if isinstance(r, str) else json.dumps(r) for r in rows).encode(), b""


def install(missing=()):
    """Harness: substitui o subprocesso das ferramentas da etapa 4 (mantém o executor anterior para as demais)."""
    from cti import pdtools
    fake = FakePD4(missing)
    previous = pdtools.RUNNER

    def runner(args, timeout, cancel_check, cwd, env):
        if Path(args[0]).name in pdtools.STAGE4:
            return fake(args, timeout, cancel_check, cwd, env)
        return previous(args, timeout, cancel_check, cwd, env)
    pdtools.RUNNER = runner
    old_binary = pdtools.binary
    pdtools.binary = lambda tool: f"/opt/simulado/{tool}" if tool in pdtools.STAGE4 and tool not in fake.missing else old_binary(tool)
    from cti import notify
    notify.SYNC = True
    return fake
