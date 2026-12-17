"""v2.4.2 — rotas de "Limpar pesquisas" (somente administrador; POST com CSRF — regras aplicadas em ``cti.api.auth_guard``)."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from . import cleanup

router = APIRouter(prefix="/api/cleanup", tags=["limpeza"])


class CleanupBody(BaseModel):
    categories: list[str] | None = None
    confirm: str = ""
    keep_mitre: bool = True


def _who(request: Request) -> tuple[str | None, str | None]:
    user = getattr(request.state, "user", None) or {}
    return user.get("username"), (request.client.host if request.client else None)


def _bool(v: str | None, default: bool = True) -> bool:
    if v is None or v == "":
        return default
    return str(v).strip().lower() not in ("0", "false", "nao", "não", "no", "off")


@router.get("/preview")
def preview(categories: str | None = None, keep_mitre: str | None = None):
    """Simulação: contagens por categoria (nada é apagado). ``categories`` separadas por vírgula; vazio = padrão."""
    try:
        return cleanup.preview(categories if categories else None, keep_mitre=_bool(keep_mitre))
    except cleanup.CleanupError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.post("/run")
def run(body: CleanupBody, request: Request):
    actor, ip = _who(request)
    if (body.confirm or "") != cleanup.CONFIRM_WORD:
        cleanup.audit_failure("confirmação ausente ou diferente de APAGAR", actor, ip)
        raise HTTPException(400, f"Confirmação necessária: digite {cleanup.CONFIRM_WORD} (em maiúsculas) para apagar.")
    if body.categories is not None and not [c for c in body.categories if str(c or "").strip()]:
        raise HTTPException(400, "Escolha ao menos uma categoria.")
    try:
        return cleanup.run(body.categories, keep_mitre=body.keep_mitre, make_backup=True, actor=actor, ip=ip)
    except cleanup.CleanupError as exc:
        raise HTTPException(400, str(exc)) from exc
    except cleanup.CleanupBusy as exc:
        cleanup.audit_failure(f"recusada: {exc}", actor, ip)
        raise HTTPException(409, str(exc)) from exc
