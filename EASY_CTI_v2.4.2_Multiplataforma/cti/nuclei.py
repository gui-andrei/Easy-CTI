"""nuclei (ProjectDiscovery, licença MIT) executado pelo CTI como subprocesso controlado (v2.3.0).

* Nunca usa shell: lista de argumentos, ambiente mínimo (PATH/HOME), tempo limite e diretório de trabalho
  dentro de ``data/active``. Roda com o mesmo usuário (sem privilégios) do CTI.
* Somente contra alvos do escopo autorizado (a trava fica em ``active_findings.start_flow``).
* Saída JSONL (``-jsonl`` no nuclei v3; ``-json`` no v2 — detectado por ``nuclei -version``).
* Padrões seguros: ``-disable-update-check``, ``-no-interactsh`` (sem servidores OAST externos),
  ``-omit-raw`` (sem requisição/resposta brutas), limite de taxa e concorrência, severidades
  medium/high/critical e tags kev,cve,exposure,misconfig,tech. As tags dos,intrusive,fuzz,bruteforce e
  default-login ficam SEMPRE excluídas, salvo opção explícita do administrador por varredura.
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any

from . import pdtools
from .config import settings

DANGEROUS_TAGS = ("dos", "intrusive", "fuzz", "bruteforce", "default-login")
DEFAULT_TAGS = "kev,cve,exposure,misconfig,tech"
DEFAULT_SEVERITY = "medium,high,critical"
SEVERITIES = {"info", "low", "medium", "high", "critical"}
TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,40}$")
SECRET_RE = re.compile(r"(passw(or)?d|senha|secret|token|api[_-]?key|authorization|bearer|cookie|session|jwt|"
                       r"private[_ -]?key|aws_|access[_-]?key)", re.I)
LONG_SECRET_RE = re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}|[A-Za-z0-9+/]{32,}={0,2}|"
                            r"AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,})\b")
MAX_OUTPUT = 50 * 1024 * 1024
INSTALL_HELP = ("nuclei não encontrado. Ubuntu: baixe o binário em github.com/projectdiscovery/nuclei/releases "
                "(ou `go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`); Windows: "
                "`winget install ProjectDiscovery.Nuclei` ou o .zip das releases do GitHub. Depois defina CTI_NUCLEI_PATH "
                "ou deixe o executável no PATH. Veja docs/NUCLEI.md.")


class NucleiMissing(LookupError):
    pass


class NucleiError(RuntimeError):
    pass


def _int(name: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(os.getenv(name, str(default)))))
    except ValueError:
        return default


def config() -> dict[str, Any]:
    return {"enabled": os.getenv("CTI_NUCLEI_ENABLED", "true").strip().lower() not in {"0", "false", "no", "off"},
            "path": os.getenv("CTI_NUCLEI_PATH", "").strip(),
            "rate_limit": _int("CTI_NUCLEI_RATE_LIMIT", 50, 1, 500), "concurrency": _int("CTI_NUCLEI_CONCURRENCY", 10, 1, 50),
            "timeout_minutes": _int("CTI_NUCLEI_TIMEOUT_MINUTES", 60, 1, 600),
            "severity": clean_severity(os.getenv("CTI_NUCLEI_SEVERITY", DEFAULT_SEVERITY)),
            "tags": clean_tags(os.getenv("CTI_NUCLEI_TAGS", DEFAULT_TAGS)) or DEFAULT_TAGS.split(",")}


def clean_tags(value: Any) -> list[str]:
    items = value if isinstance(value, list) else str(value or "").replace(" ", "").split(",")
    return [t for t in (str(x).strip().lower().rstrip("?") for x in items) if TAG_RE.fullmatch(t)][:40]


def clean_severity(value: Any) -> list[str]:
    items = value if isinstance(value, list) else str(value or "").replace(" ", "").split(",")
    out = [s for s in (str(x).strip().lower() for x in items) if s in SEVERITIES]
    return out or DEFAULT_SEVERITY.split(",")


def work_dir() -> Path:
    return pdtools.work_dir()


def binary() -> str | None:
    return pdtools.binary("nuclei")


def _run(args: list[str], timeout: int, cancel_check=None) -> tuple[int, str, str]:
    try:
        code, out, err = pdtools.RUNNER(args, timeout, cancel_check, str(work_dir()), pdtools.env())
    except FileNotFoundError as exc:
        raise NucleiMissing(INSTALL_HELP) from exc
    except pdtools.ToolError as exc:
        raise NucleiError(str(exc)) from exc
    return code, (out or b"")[:MAX_OUTPUT].decode("utf-8", "replace"), (err or b"").decode("utf-8", "replace")


def version_info() -> dict[str, Any]:
    exe = binary()
    if not exe:
        raise NucleiMissing(INSTALL_HELP)
    _code, out, err = _run([exe, "-version"], 60)
    text = out + err
    m = re.search(r"(?:Engine Version|Current Version|nuclei)[^\d]*v?(\d+\.\d+\.\d+)", text, re.I)
    t = re.search(r"Templates? Version[^\d]*v?(\d+\.\d+\.\d+)", text, re.I)
    ver = m.group(1) if m else None
    major = int(ver.split(".")[0]) if ver else 3
    return {"path": exe, "version": ver, "templates_version": t.group(1) if t else None,
            "json_flag": "-jsonl" if major >= 3 else "-json", "raw": re.sub(r"\x1b\[[0-9;]*m", "", text).strip()[:400]}


def status() -> dict[str, Any]:
    cfg = config()
    out = {"name": "nuclei", "enabled": cfg["enabled"], "installed": False, "path": None, "version": None,
           "templates_version": None, "defaults": {k: cfg[k] for k in ("rate_limit", "concurrency", "timeout_minutes", "severity", "tags")},
           "always_excluded_tags": list(DANGEROUS_TAGS), "message": None}
    exe = binary()
    if not cfg["enabled"]:
        out["message"] = "nuclei desativado (CTI_NUCLEI_ENABLED=false)."
    elif not exe:
        out["message"] = INSTALL_HELP
    else:
        out.update(installed=True, path=exe)
        tpl = Path(os.path.expanduser("~")) / "nuclei-templates"
        if tpl.is_dir():
            out["templates_dir"] = str(tpl)
            out["templates_updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(tpl.stat().st_mtime))
    return out


def build_command(exe: str, targets_file: str, json_flag: str = "-jsonl", severity: list[str] | None = None,
                  tags: list[str] | None = None, rate_limit: int | None = None, concurrency: int | None = None,
                  allow_dangerous: list[str] | None = None) -> list[str]:
    """Linha de comando (lista, sem shell). As tags perigosas ficam excluídas salvo opção explícita."""
    cfg = config()
    allow = {t for t in clean_tags(allow_dangerous or []) if t in DANGEROUS_TAGS}
    tags = [t for t in clean_tags(tags or cfg["tags"]) if t not in DANGEROUS_TAGS or t in allow] or DEFAULT_TAGS.split(",")
    excluded = [t for t in DANGEROUS_TAGS if t not in allow]
    rate = max(1, min(500, int(rate_limit or cfg["rate_limit"])))
    conc = max(1, min(50, int(concurrency or cfg["concurrency"])))
    cmd = [exe, "-l", targets_file, json_flag, "-silent", "-nc", "-disable-update-check", "-no-interactsh", "-omit-raw",
           "-rate-limit", str(rate), "-concurrency", str(conc), "-timeout", "10", "-retries", "1",
           "-severity", ",".join(clean_severity(severity or cfg["severity"])), "-tags", ",".join(tags)]
    if excluded:
        cmd += ["-exclude-tags", ",".join(excluded)]
    return cmd


def redact(value: Any, depth: int = 0) -> Any:
    """Remove segredos de evidências (tokens, senhas, chaves) e trunca textos."""
    if depth > 4:
        return None
    if isinstance(value, dict):
        return {k: ("[redigido]" if SECRET_RE.search(str(k)) else redact(v, depth + 1)) for k, v in list(value.items())[:30]}
    if isinstance(value, list):
        return [redact(v, depth + 1) for v in value[:20]]
    if isinstance(value, str):
        v = LONG_SECRET_RE.sub("[redigido]", value)
        if SECRET_RE.search(v) and re.search(r"[:=]\s*\S{4,}", v):
            v = re.sub(r"([:=]\s*)\S.*", r"\1[redigido]", v)
        return v[:500]
    return value


def _cves(classification: dict[str, Any]) -> list[str]:
    raw = classification.get("cve-id") or classification.get("cve_id") or []
    raw = raw if isinstance(raw, list) else [raw]
    return sorted({str(c).upper() for c in raw if re.fullmatch(r"(?i)CVE-\d{4}-\d{4,}", str(c or ""))})


def parse_jsonl(text: str) -> dict[str, Any]:
    """Resultados do nuclei normalizados; linhas inválidas são contadas e ignoradas."""
    results, bad = [], 0
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except ValueError:
            bad += 1
            continue
        if not isinstance(r, dict):
            bad += 1
            continue
        info = r.get("info") if isinstance(r.get("info"), dict) else {}
        cls = info.get("classification") if isinstance(info.get("classification"), dict) else {}
        tid = str(r.get("template-id") or r.get("templateID") or r.get("template") or "")[:120]
        matched = str(r.get("matched-at") or r.get("matched") or r.get("host") or "")[:500]
        if not tid or not matched:
            bad += 1
            continue
        num = lambda v: float(v) if isinstance(v, (int, float)) or re.fullmatch(r"\d+(\.\d+)?", str(v or "")) else None
        results.append({
            "template_id": tid, "name": str(info.get("name") or tid)[:200],
            "severity": str(info.get("severity") or "unknown").lower()[:12], "cves": _cves(cls),
            "cvss": num(cls.get("cvss-score")), "epss": num(cls.get("epss-score")),
            "epss_percentile": num(cls.get("epss-percentile")), "cwe": cls.get("cwe-id") if isinstance(cls.get("cwe-id"), list) else [],
            "tags": [str(t)[:40] for t in (info.get("tags") or [])][:20] if isinstance(info.get("tags"), list)
            else [t for t in str(info.get("tags") or "").split(",") if t][:20],
            "matched_at": matched, "host": str(r.get("host") or "")[:300], "ip": str(r.get("ip") or "")[:64],
            "port": str(r.get("port") or "")[:8], "type": str(r.get("type") or "")[:20],
            "extracted": redact(r.get("extracted-results") or [])[:10] if isinstance(r.get("extracted-results"), list) else [],
            "matcher": str(r.get("matcher-name") or "")[:80], "timestamp": str(r.get("timestamp") or "")[:40],
            "description": redact(str(info.get("description") or ""))[:600],
            "remediation": redact(str(info.get("remediation") or ""))[:600]})
    return {"results": results, "invalid_lines": bad}


def run_scan(targets: list[str], run_id: str, severity: list[str] | None = None, tags: list[str] | None = None,
             rate_limit: int | None = None, concurrency: int | None = None, allow_dangerous: list[str] | None = None,
             cancel_check=None) -> dict[str, Any]:
    cfg = config()
    if not cfg["enabled"]:
        raise NucleiMissing("nuclei desativado (CTI_NUCLEI_ENABLED=false).")
    info = version_info()
    safe_run = re.sub(r"[^A-Za-z0-9_-]", "", run_id)[:64] or "run"
    tfile = work_dir() / f"{safe_run}_alvos.txt"
    clean = [t for t in dict.fromkeys(targets) if re.fullmatch(r"(https?://)?[A-Za-z0-9.:\[\]_/-]{3,300}", t)][:2000]
    if not clean:
        raise ValueError("Nenhum alvo válido para o nuclei.")
    tfile.write_text("\n".join(clean) + "\n", encoding="utf-8")
    cmd = build_command(info["path"], str(tfile), info["json_flag"], severity, tags, rate_limit, concurrency, allow_dangerous)
    started = time.time()
    try:
        code, out, err = _run(cmd, cfg["timeout_minutes"] * 60, cancel_check)
    finally:
        tfile.unlink(missing_ok=True)
    parsed = parse_jsonl(out)
    if code not in (0, None) and not parsed["results"]:
        raise NucleiError(f"nuclei terminou com código {code}: {redact(err[-600:])[:300]}")
    return {"version": info["version"], "command": [Path(cmd[0]).name] + cmd[1:], "targets": len(clean),
            "duration_s": round(time.time() - started, 1), **parsed}


def update_templates() -> dict[str, Any]:
    exe = binary()
    if not exe:
        raise NucleiMissing(INSTALL_HELP)
    code, out, err = _run([exe, "-update-templates", "-disable-update-check"], 15 * 60)
    text = out + err
    if code not in (0, None):
        raise NucleiError(f"Falha ao atualizar templates (código {code}).")
    return {"ok": True, "output": redact(text.strip())[-400:]}
