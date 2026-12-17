"""Ferramentas ProjectDiscovery (licença MIT) executadas pelo CTI: subfinder, dnsx, naabu, httpx e nuclei (v2.3.0);
tlsx, uncover, asnmap, vulnx e notify (v2.4.0, etapa 4 — ver ``cti/pd_extra.py``).

Padrão único para todas: subprocesso controlado (lista de argumentos, ``shell=False``), ambiente mínimo,
tempo limite, cancelamento, diretório de trabalho em ``data/active``, detecção do executável no PATH ou em
``CTI_<FERRAMENTA>_PATH``, ``CTI_<FERRAMENTA>_ENABLED=true`` por padrão e versão detectada com ``-version``.
Formatos JSON/JSONL e opções conferidos a partir da documentação pública das ferramentas — **validação com
os binários reais pendente** (docs/PROJECTDISCOVERY.md). Se um binário faltar, o pipeline segue sem ele.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

from .config import settings

TOOLS = {
    "subfinder": {"label": "subfinder — subdomínios (passivo)", "module": "github.com/projectdiscovery/subfinder/v2/cmd/subfinder",
                  "winget": "ProjectDiscovery.Subfinder", "active": False},
    "dnsx": {"label": "dnsx — resolução DNS (A/AAAA/CNAME)", "module": "github.com/projectdiscovery/dnsx/cmd/dnsx",
             "winget": "ProjectDiscovery.Dnsx", "active": False},
    "naabu": {"label": "naabu — portas TCP (ATIVO)", "module": "github.com/projectdiscovery/naabu/v2/cmd/naabu",
              "winget": "ProjectDiscovery.Naabu", "active": True},
    "httpx": {"label": "httpx — sondagem web (ATIVO)", "module": "github.com/projectdiscovery/httpx/cmd/httpx",
              "winget": "ProjectDiscovery.Httpx", "active": True},
    "nuclei": {"label": "nuclei — validação de vulnerabilidades (ATIVO)", "module": "github.com/projectdiscovery/nuclei/v3/cmd/nuclei",
               "winget": "ProjectDiscovery.Nuclei", "active": True},
    # v2.4.0 (etapa 4)
    "tlsx": {"label": "tlsx — postura TLS (ATIVO)", "module": "github.com/projectdiscovery/tlsx/cmd/tlsx",
             "winget": None, "active": True},
    "uncover": {"label": "uncover — buscadores de internet (passivo, consome créditos)", "module": "github.com/projectdiscovery/uncover/cmd/uncover",
                "winget": None, "active": False},
    "asnmap": {"label": "asnmap — ASN e faixas (passivo; só sugere escopo)", "module": "github.com/projectdiscovery/asnmap/cmd/asnmap",
               "winget": None, "active": False},
    "vulnx": {"label": "vulnx — inteligência de CVE (sucessor do cvemap)", "module": "github.com/projectdiscovery/vulnx/v2/cmd/vulnx",
              "winget": None, "active": False, "version_args": ["version", "--disable-update-check"]},
    "notify": {"label": "notify — alertas para Teams/Slack/Discord/e-mail", "module": "github.com/projectdiscovery/notify/cmd/notify",
               "winget": None, "active": False},
}
STAGE4 = ("tlsx", "uncover", "asnmap", "vulnx", "notify")
DEFAULTS = {"subfinder": {"rate": 0, "concurrency": 10, "timeout": 10}, "dnsx": {"rate": 100, "concurrency": 50, "timeout": 10},
            "naabu": {"rate": 300, "concurrency": 25, "timeout": 30, "top_ports": "100"},
            "httpx": {"rate": 50, "concurrency": 25, "timeout": 20}, "nuclei": {"rate": 50, "concurrency": 10, "timeout": 60},
            "tlsx": {"rate": 0, "concurrency": 25, "timeout": 15}, "uncover": {"rate": 0, "concurrency": 1, "timeout": 5},
            "asnmap": {"rate": 0, "concurrency": 1, "timeout": 5}, "vulnx": {"rate": 0, "concurrency": 1, "timeout": 5},
            "notify": {"rate": 1, "concurrency": 1, "timeout": 2}}
# CNAMEs para serviços SaaS em que um registro pendente pode permitir "subdomain takeover" (lista conservadora)
TAKEOVER_SUFFIXES = (".s3.amazonaws.com", ".s3-website", ".cloudfront.net", ".azurewebsites.net", ".cloudapp.net",
                     ".cloudapp.azure.com", ".trafficmanager.net", ".blob.core.windows.net", ".azureedge.net", ".herokuapp.com",
                     ".herokudns.com", ".github.io", ".bitbucket.io", ".netlify.app", ".netlify.com", ".pantheonsite.io",
                     ".wpengine.com", ".zendesk.com", ".readthedocs.io", ".ghost.io", ".myshopify.com", ".surge.sh",
                     ".fly.dev", ".vercel.app", ".unbouncepages.com", ".helpscoutdocs.com", ".freshdesk.com")
HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
MAX_OUTPUT = 50 * 1024 * 1024


class ToolMissing(LookupError):
    pass


class ToolError(RuntimeError):
    pass


class Cancelled(RuntimeError):
    pass


def _popen_run(args: list[str], timeout: int, cancel_check: Callable[[], bool] | None, cwd: str, env: dict) -> tuple[int, bytes, bytes]:
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False, cwd=cwd, env=env)
    deadline = time.time() + timeout
    while True:
        try:
            out, err = proc.communicate(timeout=1)
            return proc.returncode, out[:MAX_OUTPUT], err[-20000:]
        except subprocess.TimeoutExpired:
            if cancel_check and cancel_check():
                proc.kill()
                proc.communicate()
                raise Cancelled("Execução cancelada pelo usuário.")
            if time.time() > deadline:
                proc.kill()
                proc.communicate()
                raise ToolError(f"{Path(args[0]).name} excedeu o tempo limite de {max(1, timeout // 60)} min e foi interrompido.")


RUNNER: Callable[..., tuple[int, bytes, bytes]] = _popen_run  # substituível nos testes (subprocesso simulado)


def _int(name: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(os.getenv(name, str(default)))))
    except ValueError:
        return default


def config(tool: str) -> dict[str, Any]:
    up, d = tool.upper(), DEFAULTS[tool]
    cfg = {"enabled": os.getenv(f"CTI_{up}_ENABLED", "true").strip().lower() not in {"0", "false", "no", "off"},
           "path": os.getenv(f"CTI_{up}_PATH", "").strip(),
           "rate": _int(f"CTI_{up}_RATE_LIMIT", d["rate"], 0, 5000), "concurrency": _int(f"CTI_{up}_CONCURRENCY", d["concurrency"], 1, 200),
           "timeout_minutes": _int(f"CTI_{up}_TIMEOUT_MINUTES", d["timeout"], 1, 600)}
    if tool == "naabu":
        tp = os.getenv("CTI_NAABU_TOP_PORTS", d["top_ports"]).strip()
        cfg["top_ports"] = tp if tp in {"100", "1000"} else "100"
    return cfg


def work_dir() -> Path:
    path = Path(settings().db_path).parent / "active"
    path.mkdir(parents=True, exist_ok=True)
    return path


def env() -> dict[str, str]:
    return {k: os.environ[k] for k in ("PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP")
            if k in os.environ}


def binary(tool: str) -> str | None:
    cfg = config(tool)
    if cfg["path"]:
        p = Path(cfg["path"]).expanduser()
        return str(p) if p.is_file() and os.access(p, os.X_OK) else None
    return shutil.which(tool)


def install_help(tool: str) -> str:
    t = TOOLS[tool]
    win = f"winget {t['winget']} ou .zip das releases" if t.get("winget") else ".zip das releases com SHA-256 conferido"
    return (f"{tool} não encontrado. Ubuntu: `./install_ubuntu.sh --install-projectdiscovery` (usa `go install -v {t['module']}@latest`) "
            f"ou baixe o binário em github.com/projectdiscovery/{tool}/releases; Windows: `.\\install_windows.ps1 "
            f"-InstallProjectDiscovery` ({win}). Defina CTI_{tool.upper()}_PATH se não estiver "
            "no PATH. Veja docs/PROJECTDISCOVERY.md.")


def run(tool: str, args: list[str], timeout_s: int | None = None, cancel_check: Callable[[], bool] | None = None,
        extra_env: dict[str, str] | None = None) -> tuple[int, str, str]:
    """``extra_env``: variáveis só para este processo (ex.: ``PDCP_API_KEY``) — segredos nunca vão na linha de comando."""
    exe = binary(tool)
    if not config(tool)["enabled"]:
        raise ToolMissing(f"{tool} desativado (CTI_{tool.upper()}_ENABLED=false).")
    if not exe:
        raise ToolMissing(install_help(tool))
    penv = env()
    penv.update({k: v for k, v in (extra_env or {}).items() if v})
    try:
        code, out, err = RUNNER([exe] + args, timeout_s or config(tool)["timeout_minutes"] * 60, cancel_check, str(work_dir()), penv)
    except FileNotFoundError as exc:
        raise ToolMissing(install_help(tool)) from exc
    return code, (out or b"").decode("utf-8", "replace"), (err or b"").decode("utf-8", "replace")


def version(tool: str) -> dict[str, Any]:
    code, out, err = run(tool, list(TOOLS[tool].get("version_args") or ["-version"]), 60)
    text = out + err
    m = re.search(r"(?:Version|version|v)[^\d]{0,12}(\d+\.\d+\.\d+)", text)
    ver = m.group(1) if m else None
    return {"tool": tool, "path": binary(tool), "version": ver, "major": int(ver.split(".")[0]) if ver else None,
            "raw": re.sub(r"\x1b\[[0-9;]*m", "", text).strip()[:300]}


def status() -> dict[str, Any]:
    out = {}
    for tool, meta in TOOLS.items():
        cfg = config(tool)
        exe = binary(tool) if cfg["enabled"] else None
        out[tool] = {"label": meta["label"], "enabled": cfg["enabled"], "installed": bool(exe), "path": exe, "active": meta["active"],
                     "defaults": {k: v for k, v in cfg.items() if k not in ("enabled", "path")},
                     "message": None if exe else (f"{tool} desativado (CTI_{tool.upper()}_ENABLED=false)." if not cfg["enabled"]
                                                  else install_help(tool))}
    return out


@contextlib.contextmanager
def private_files(run_id: str, files: dict[str, str]):
    """Arquivos temporários com segredos (provider-config do uncover/notify): pasta própria 0700 em ``data/active``,
    arquivos 0600, apagados ao sair (mesmo em erro). No Windows a ACL da pasta do usuário protege os arquivos."""
    safe = re.sub(r"[^A-Za-z0-9_-]", "", run_id)[:40] or "run"
    folder = Path(tempfile.mkdtemp(prefix=f".s_{safe}_", dir=str(work_dir())))
    try:
        os.chmod(folder, 0o700)
        paths = {}
        for name, content in files.items():
            p = folder / re.sub(r"[^A-Za-z0-9_.-]", "", name)
            fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
            os.chmod(p, 0o600)
            paths[name] = str(p)
        yield paths
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def write_list(run_id: str, name: str, items: list[str]) -> Path:
    safe = re.sub(r"[^A-Za-z0-9_-]", "", run_id)[:64] or "run"
    path = work_dir() / f"{safe}_{name}.txt"
    path.write_text("\n".join(items) + "\n", encoding="utf-8")
    return path


def _lines(text: str) -> tuple[list[dict], int]:
    rows, bad = [], 0
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
            if isinstance(r, dict):
                rows.append(r)
            else:
                bad += 1
        except ValueError:
            bad += 1
    return rows, bad


# ----------------------------------------------------------------------------- comandos (sem shell)
def cmd_subfinder(domain: str, provider_config: str | None = None) -> list[str]:
    c = config("subfinder")
    args = ["-d", domain, "-silent", "-oJ", "-nc", "-t", str(c["concurrency"]), "-timeout", "30", "-max-time", str(c["timeout_minutes"])]
    if c["rate"]:
        args += ["-rl", str(c["rate"])]
    if provider_config:
        args += ["-pc", provider_config]
    return args


def cmd_dnsx(list_file: str) -> list[str]:
    c = config("dnsx")
    return ["-l", list_file, "-json", "-silent", "-nc", "-a", "-aaaa", "-cname", "-resp", "-rcode", "noerror,nxdomain,servfail",
            "-t", str(c["concurrency"]), "-rl", str(max(1, c["rate"])), "-retry", "2"]


def cmd_naabu(list_file: str, ports: str | None = None) -> list[str]:
    c = config("naabu")
    args = ["-list", list_file, "-json", "-silent", "-nc", "-scan-type", "c", "-exclude-cdn", "-rate", str(max(1, c["rate"])),
            "-c", str(c["concurrency"]), "-retries", "1", "-timeout", "1000", "-disable-update-check"]
    if ports and re.fullmatch(r"[0-9,\-]{1,200}", ports):
        args += ["-p", ports]
    else:
        args += ["-top-ports", c["top_ports"]]
    return args


def cmd_httpx(list_file: str) -> list[str]:
    c = config("httpx")
    return ["-l", list_file, "-json", "-silent", "-nc", "-sc", "-title", "-td", "-server", "-ip", "-cdn", "-tls-grab",
            "-rl", str(max(1, c["rate"])), "-t", str(c["concurrency"]), "-timeout", "10", "-retries", "1", "-disable-update-check"]


# ----------------------------------------------------------------------------- parsers tolerantes
def parse_subfinder(text: str, root: str) -> dict[str, Any]:
    rows, bad = _lines(text)
    hosts = set()
    for r in rows:
        h = str(r.get("host") or r.get("subdomain") or "").strip().lower().rstrip(".")
        if HOST_RE.fullmatch(h):
            hosts.add(h)
    for line in (text or "").splitlines():  # alguns modos imprimem só o nome
        h = line.strip().lower().rstrip(".")
        if HOST_RE.fullmatch(h):
            hosts.add(h)
    return {"hosts": sorted(hosts), "invalid_lines": bad, "root": root}


def is_takeover_candidate(cnames: list[str], has_address: bool, rcode: str | None) -> str | None:
    for c in cnames:
        c = c.lower().rstrip(".")
        if any(c.endswith(sfx) or sfx.strip(".") in c for sfx in TAKEOVER_SUFFIXES):
            if not has_address or (rcode or "").upper() in ("NXDOMAIN", "SERVFAIL"):
                return c
    return None


def parse_dnsx(text: str) -> dict[str, Any]:
    rows, bad = _lines(text)
    out = []
    for r in rows:
        host = str(r.get("host") or "").lower().rstrip(".")
        if not HOST_RE.fullmatch(host):
            bad += 1
            continue
        lst = lambda k: [str(x).lower().rstrip(".") for x in (r.get(k) or []) if isinstance(x, str)][:20]
        a, aaaa, cname = lst("a"), lst("aaaa"), lst("cname")
        rcode = str(r.get("status_code") or r.get("rcode") or "").upper() or None
        tk = is_takeover_candidate(cname, bool(a or aaaa), rcode)
        out.append({"host": host, "a": a, "aaaa": aaaa, "cname": cname, "rcode": rcode, "takeover_cname": tk})
    return {"records": out, "invalid_lines": bad}


def parse_naabu(text: str) -> dict[str, Any]:
    rows, bad = _lines(text)
    out, seen = [], set()
    for r in rows:
        port = r.get("port")
        if isinstance(port, dict):
            port = port.get("Port") or port.get("port")
        try:
            port = int(port)
        except (TypeError, ValueError):
            bad += 1
            continue
        host = str(r.get("host") or r.get("ip") or "").lower()
        ip = str(r.get("ip") or "")
        if not host or not (0 < port < 65536):
            bad += 1
            continue
        if (host, port) in seen:
            continue
        seen.add((host, port))
        out.append({"host": host, "ip": ip, "port": port, "tls": bool(r.get("tls") or (isinstance(r.get("port"), dict) and r["port"].get("TLS")))})
    return {"ports": out, "invalid_lines": bad}


def parse_httpx(text: str) -> dict[str, Any]:
    rows, bad = _lines(text)
    out = []
    for r in rows:
        url = str(r.get("url") or "")
        if not url.startswith(("http://", "https://")):
            bad += 1
            continue
        tls = r.get("tls") or r.get("tls-grab") or {}
        tech = r.get("tech") or r.get("technologies") or []
        out.append({"url": url[:300], "input": str(r.get("input") or "")[:300], "host": str(r.get("host") or "")[:300],
                    "port": str(r.get("port") or ""), "status": r.get("status_code") or r.get("status-code"),
                    "title": str(r.get("title") or "")[:200], "server": str(r.get("webserver") or r.get("server") or "")[:200],
                    "tech": [str(t)[:60] for t in tech][:20] if isinstance(tech, list) else [],
                    "cdn": bool(r.get("cdn")), "cdn_name": str(r.get("cdn_name") or "")[:60],
                    "ips": [str(x) for x in (r.get("a") or [])][:8],
                    "tls_not_after": (tls.get("not_after") if isinstance(tls, dict) else None),
                    "tls_subject_cn": (tls.get("subject_cn") if isinstance(tls, dict) else None)})
    return {"live": out, "invalid_lines": bad}
