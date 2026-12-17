"""Diagnóstico e estado de execução multiplataforma do CTI.

Este módulo não inicia nem encerra processos. Ele fornece verificações determinísticas
usadas pelo operador e pelos scripts de Windows/Ubuntu.
"""
from __future__ import annotations

import importlib.util
import json
import os
import platform
import socket
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from . import __version__
from .config import settings

_REQUIRED_MODULES = (
    "fastapi", "uvicorn", "streamlit", "requests", "pydantic", "dotenv",
    "multipart", "cryptography", "dns",
)


def _check(name: str, ok: bool, detail: str, *, level: str | None = None) -> dict[str, Any]:
    return {
        "name": name,
        "ok": bool(ok),
        "level": level or ("ok" if ok else "error"),
        "detail": detail,
    }


def port_available(host: str, port: int) -> bool:
    """Retorna True se a porta puder ser vinculada neste host."""
    bind_host = "127.0.0.1" if host in {"localhost", "::1"} else host
    family = socket.AF_INET6 if ":" in bind_host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((bind_host, port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def _http(url: str, *, expect_json_status: bool = False, timeout: float = 1.5) -> tuple[bool, str]:
    try:
        request = urllib.request.Request(url, headers={"User-Agent": f"CTI/{__version__} runtime-check"})
        with urllib.request.urlopen(request, timeout=timeout) as response:
            if response.status != 200:
                return False, f"HTTP {response.status}"
            if not expect_json_status:
                return True, "HTTP 200"
            payload = json.loads(response.read().decode("utf-8"))
            if payload.get("status") != "ok":
                return False, "resposta sem status=ok"
            return True, f"HTTP 200 · CTI {payload.get('version', '?')}"
    except (OSError, urllib.error.URLError, ValueError, json.JSONDecodeError) as exc:
        return False, f"indisponível ({type(exc).__name__})"


def _pid_state(path: Path) -> tuple[bool, str]:
    if not path.is_file():
        return False, "PID não registrado"
    try:
        pid = int(path.read_text(encoding="utf-8").strip())
        if pid <= 0:
            raise ValueError
        os.kill(pid, 0)
        return True, f"PID {pid} ativo"
    except PermissionError:
        return True, f"PID {path.read_text(encoding='utf-8').strip()} existe (sem permissão para consultar)"
    except (OSError, ValueError):
        return False, "PID obsoleto"


def doctor_report(*, check_ports: bool = True) -> dict[str, Any]:
    cfg = settings()
    checks: list[dict[str, Any]] = []
    py_ok = sys.version_info >= (3, 10)
    checks.append(_check("python", py_ok, f"{platform.python_implementation()} {platform.python_version()}"))

    try:
        cfg.validate_network_binding()
        checks.append(_check("network_config", True, f"{cfg.host} · API {cfg.api_port} · Streamlit {cfg.dashboard_port}"))
    except RuntimeError as exc:
        checks.append(_check("network_config", False, str(exc)))

    dashboard = cfg.root / "docs" / f"CTI_v{__version__.split('-')[0]}_Dashboard_Completo.html"
    checks.append(_check("html_dashboard", dashboard.is_file(), str(dashboard.relative_to(cfg.root))))

    missing = [name for name in _REQUIRED_MODULES if importlib.util.find_spec(name) is None]
    checks.append(_check("dependencies", not missing, "todas disponíveis" if not missing else "ausentes: " + ", ".join(missing)))

    for folder_name in ("data", "logs", "run"):
        folder = cfg.root / folder_name
        writable = folder.is_dir() and os.access(folder, os.W_OK)
        checks.append(_check(f"folder_{folder_name}", writable, f"{folder_name}/ " + ("gravável" if writable else "ausente ou sem escrita")))

    if check_ports and cfg.api_port != cfg.dashboard_port:
        api_free = port_available(cfg.host, cfg.api_port)
        ui_free = port_available(cfg.host, cfg.dashboard_port)
        checks.append(_check("api_port", api_free, f"porta {cfg.api_port} " + ("livre" if api_free else "ocupada")))
        checks.append(_check("dashboard_port", ui_free, f"porta {cfg.dashboard_port} " + ("livre" if ui_free else "ocupada")))

    return {
        "ok": all(item["ok"] for item in checks),
        "version": __version__,
        "platform": platform.platform(),
        "checks": checks,
    }


def service_status() -> dict[str, Any]:
    cfg = settings()
    api_ok, api_detail = _http(f"http://127.0.0.1:{cfg.api_port}/health", expect_json_status=True)
    html_ok, html_detail = _http(f"http://127.0.0.1:{cfg.api_port}/dashboard")
    ui_ok, ui_detail = _http(f"http://127.0.0.1:{cfg.dashboard_port}/_stcore/health")
    api_pid, api_pid_detail = _pid_state(cfg.root / "run" / "api.pid")
    ui_pid, ui_pid_detail = _pid_state(cfg.root / "run" / "dashboard.pid")
    checks = [
        _check("api", api_ok, api_detail),
        _check("html_dashboard", html_ok, html_detail),
        _check("streamlit", ui_ok, ui_detail, level="ok" if ui_ok else "warning"),
        _check("api_pid", api_pid, api_pid_detail, level="ok" if api_pid else "warning"),
        _check("dashboard_pid", ui_pid, ui_pid_detail, level="ok" if ui_pid else "warning"),
    ]
    return {
        "ok": api_ok and html_ok,
        "version": __version__,
        "urls": {
            "html": f"http://{cfg.host}:{cfg.api_port}/dashboard",
            "api_health": f"http://{cfg.host}:{cfg.api_port}/health",
            "api_docs": f"http://{cfg.host}:{cfg.api_port}/docs",
            "streamlit": f"http://{cfg.host}:{cfg.dashboard_port}",
        },
        "checks": checks,
    }


def print_report(report: dict[str, Any], *, as_json: bool = False) -> None:
    if as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return
    print(f"CTI {report.get('version', __version__)} · {'OK' if report.get('ok') else 'ATENÇÃO'}")
    for item in report.get("checks", []):
        icon = "OK" if item["ok"] else ("AVISO" if item.get("level") == "warning" else "ERRO")
        print(f"[{icon}] {item['name']}: {item['detail']}")
    for name, url in report.get("urls", {}).items():
        print(f"{name}: {url}")
