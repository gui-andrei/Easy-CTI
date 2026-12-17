from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")


def _bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int, minimum: int, maximum: int) -> int:
    try: value = int(os.getenv(name, str(default)))
    except ValueError: value = default
    return max(minimum, min(maximum, value))


@dataclass(frozen=True)
class Settings:
    root: Path = ROOT
    host: str = field(default_factory=lambda: os.getenv("CTI_HOST", "127.0.0.1"))
    api_port: int = field(default_factory=lambda: _int("CTI_API_PORT", 8091, 1, 65535))
    dashboard_port: int = field(default_factory=lambda: _int("CTI_DASHBOARD_PORT", 8506, 1, 65535))
    allow_remote: bool = field(default_factory=lambda: _bool("CTI_ALLOW_REMOTE"))
    external_lookups: bool = field(default_factory=lambda: _bool("CTI_EXTERNAL_LOOKUPS", True))
    request_timeout: int = field(default_factory=lambda: _int("CTI_REQUEST_TIMEOUT", 12, 3, 60))
    max_upload_mb: int = field(default_factory=lambda: _int("CTI_MAX_UPLOAD_MB", 10, 1, 50))
    db_path_raw: str = field(default_factory=lambda: os.getenv("CTI_DB_PATH", "data/cti.db"))
    ai_mode: str = field(default_factory=lambda: os.getenv("CTI_AI_MODE", "local").strip().lower())
    ai_external_enabled: bool = field(default_factory=lambda: _bool("CTI_AI_EXTERNAL_ENABLED"))
    ai_base_url: str = field(default_factory=lambda: os.getenv("CTI_AI_BASE_URL", "").strip().rstrip("/"))
    ai_model: str = field(default_factory=lambda: os.getenv("CTI_AI_MODEL", "").strip())
    ai_timeout: int = field(default_factory=lambda: _int("CTI_AI_TIMEOUT", 30, 5, 120))
    posture_monitor_interval: int = field(default_factory=lambda: _int("CTI_POSTURE_MONITOR_INTERVAL_MINUTES", 0, 0, 10080))
    posture_max_assets: int = field(default_factory=lambda: _int("CTI_POSTURE_MAX_ASSETS", 50, 1, 200))
    posture_tls_asset_limit: int = field(default_factory=lambda: _int("CTI_POSTURE_TLS_ASSET_LIMIT", 20, 0, 100))
    spiderfoot_enabled: bool = field(default_factory=lambda: _bool("CTI_SPIDERFOOT_ENABLED", True))
    spiderfoot_url: str = field(default_factory=lambda: os.getenv("CTI_SPIDERFOOT_URL", "http://127.0.0.1:5001").strip().rstrip("/"))
    spiderfoot_allow_active: bool = field(default_factory=lambda: _bool("CTI_SPIDERFOOT_ALLOW_ACTIVE", True))
    spiderfoot_allow_remote_url: bool = field(default_factory=lambda: _bool("CTI_SPIDERFOOT_ALLOW_REMOTE_URL"))
    spiderfoot_timeout: int = field(default_factory=lambda: _int("CTI_SPIDERFOOT_TIMEOUT", 30, 3, 300))
    spiderfoot_auth: str = field(default_factory=lambda: os.getenv("CTI_SPIDERFOOT_AUTH", "digest").strip().lower())

    @property
    def db_path(self) -> Path:
        path = Path(self.db_path_raw).expanduser()
        path = path if path.is_absolute() else self.root / path
        return _migrate_legacy_db(path)

    def validate_network_binding(self) -> None:
        if self.host not in {"127.0.0.1", "localhost", "::1"} and not self.allow_remote:
            raise RuntimeError("Exposição remota bloqueada. Use loopback ou habilite CTI_ALLOW_REMOTE=true somente atrás de autenticação/TLS/rede controlada.")
        auth_off = os.getenv("CTI_AUTH_ENABLED", "true").strip().lower() in {"0", "false", "no", "off"}
        if auth_off and (self.allow_remote or self.host not in {"127.0.0.1", "localhost", "::1"}):
            raise RuntimeError("CTI_AUTH_ENABLED=false só é permitido com a API em loopback e CTI_ALLOW_REMOTE=false (desenvolvimento local).")
        if self.api_port == self.dashboard_port:
            raise RuntimeError("CTI_API_PORT e CTI_DASHBOARD_PORT precisam ser diferentes.")


def _migrate_legacy_db(path: Path) -> Path:
    """Migração única: renomeia o banco da v1.0.0 (data/cti_<nome>.db) para data/cti.db."""
    if path.exists() or path.name != "cti.db" or not path.parent.is_dir():
        return path
    legacy = [p for p in path.parent.glob("cti_*.db") if p.is_file()]
    if len(legacy) == 1:
        try:
            legacy[0].rename(path)
        except OSError:
            return legacy[0]
    return path


def settings() -> Settings:
    return Settings()
