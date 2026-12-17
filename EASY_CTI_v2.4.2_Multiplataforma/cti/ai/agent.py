from __future__ import annotations

import json
import re
from typing import Any
import requests
from ..config import settings
from ..db import get_investigation, save_agent_message
from ..vault import get_runtime_secret

SYSTEM_PROMPT = """Você é o Agente de IA do CTI. Responda em português, use somente as evidências fornecidas, diferencie fato, inferência e lacuna, nunca declare comprometimento sem evidência específica e nunca recomende exploração. Priorize triagem defensiva, validação e preservação de evidências."""

SECRET_KEYS = re.compile(r"(api[_-]?key|token|authorization|password|secret)", re.I)


def _sanitize(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: ("[REDACTED]" if SECRET_KEYS.search(k) else _sanitize(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize(x) for x in value[:100]]
    if isinstance(value, str):
        return value[:4000]
    return value


def local_answer(question: str, investigation: dict[str, Any] | None) -> str:
    q = question.strip()[:4000]
    if not investigation:
        return (
            "**Modo local — sem investigação associada.**\n\n"
            f"Pergunta recebida: {q}\n\n"
            "Para uma análise fundamentada, informe um `investigation_id` ou execute primeiro a análise de um IOC. "
            "O agente não consulta a internet nem executa ações automaticamente."
        )
    evidence = investigation.get("evidence", {})
    available = [name for name, item in evidence.items() if item.get("status") == "ok"]
    unavailable = [f"{name} ({item.get('status')})" for name, item in evidence.items() if item.get("status") != "ok"]
    return (
        f"**Resumo baseado em evidências**\n\n"
        f"- Indicador: `{investigation['indicator']}` ({investigation['indicator_type']})\n"
        f"- Triagem: **{investigation['verdict']}**, pontuação **{investigation['score']}/100**\n"
        f"- Síntese registrada: {investigation['summary']}\n"
        f"- Fontes com resultado: {', '.join(available) if available else 'nenhuma'}\n"
        f"- Fontes indisponíveis/não configuradas: {', '.join(unavailable) if unavailable else 'nenhuma'}\n\n"
        f"**Pergunta do analista**\n\n{q}\n\n"
        "**Interpretação**\n\nA pontuação é um mecanismo de priorização e não prova comprometimento. "
        "Confirme temporalidade, contexto do ativo, telemetria interna e possíveis falsos positivos.\n\n"
        "**Próximas ações defensivas**\n\n"
        "1. Preservar os resultados e horários das consultas.\n"
        "2. Correlacionar o IOC com eventos de EDR, DNS, proxy e firewall.\n"
        "3. Validar propriedade, criticidade e exposição do ativo.\n"
        "4. Escalar somente quando houver evidência específica e reproduzível."
    )


def external_answer(question: str, investigation: dict[str, Any] | None) -> str:
    cfg = settings()
    if not (cfg.ai_external_enabled and cfg.ai_mode == "openai_compatible"):
        raise RuntimeError("Agente externo não habilitado explicitamente")
    api_key = get_runtime_secret("AI_PROVIDER_API_KEY")
    if not (cfg.ai_base_url and api_key and cfg.ai_model):
        raise RuntimeError("Configuração externa incompleta ou cofre bloqueado")
    context = _sanitize(investigation or {})
    body = {
        "model": cfg.ai_model,
        "temperature": 0.1,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": f"Evidências JSON:\n{json.dumps(context, ensure_ascii=False)[:30000]}\n\nPergunta: {question[:4000]}"},
        ],
    }
    response = requests.post(
        f"{cfg.ai_base_url}/chat/completions",
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        json=body,
        timeout=cfg.ai_timeout,
    )
    response.raise_for_status()
    return response.json()["choices"][0]["message"]["content"]


def ask(question: str, investigation_id: int | None = None) -> dict[str, Any]:
    if not question.strip():
        raise ValueError("Pergunta vazia")
    investigation = get_investigation(investigation_id) if investigation_id else None
    if investigation_id and not investigation:
        raise LookupError("Investigação não encontrada")
    cfg = settings()
    mode = "external" if cfg.ai_mode == "openai_compatible" and cfg.ai_external_enabled else "local"
    answer = external_answer(question, investigation) if mode == "external" else local_answer(question, investigation)
    save_agent_message("user", question, investigation_id)
    save_agent_message("assistant", answer, investigation_id)
    return {"mode": mode, "answer": answer, "investigation_id": investigation_id, "external_data_sent": mode == "external"}
