# Relatório de validação — CTI v2.4.1

Data: 16/12/2026. Projeto pessoal; todos os dados de teste são fictícios (exemplo-marca.com, Empresa Exemplo Ltda, example.com, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, ASNs de documentação). Relatório da 2.4.0: `docs/archive/RELATORIO_VALIDACAO_v2.4.0.md`.

Ambiente de construção **sem rede** e sem `pip`: FastAPI, pydantic, pytest, uvicorn e Streamlit substituídos por *shims* compatíveis do harness (fora do pacote). **Elasticsearch/OpenSearch, Shodan, servidor TAXII remoto, feeds, CrowdStrike Falcon, Wazuh e as ferramentas ProjectDiscovery (subfinder, dnsx, naabu, httpx, nuclei, tlsx, uncover, asnmap, vulnx, notify) foram exercitados só por simulação** (`tests/fake_es.py`, `tests/fake_ext.py`, `tests/fake_pd4.py` e simuladores do harness) — nenhuma validação real contra esses serviços/binários foi feita.

## Resumo (2.4.1 — primeiro acesso no próprio dashboard)

| Verificação | Resultado |
|---|---|
| Suíte completa — backend **SQLite** | **407 testes, 406 aprovados** (pasta de trabalho e ZIP extraído); 1 falha ambiental conhecida (`test_runtime_doctor_without_port_probe`: uvicorn/Streamlit reais ausentes). Linha de base 2.4.0: 396 (395 ok) |
| Suíte completa — backend **Elasticsearch simulado** (paridade SQLite × cluster ao fim de cada teste) | **407 testes, 406 aprovados** (pasta de trabalho e ZIP extraído); mesma falha ambiental |
| Testes novos | `tests/test_first_run.py` — 11 testes (assistente em `/`, `/dashboard`, `/login`; `setup_required`; bootstrap + login automático; 409; política e limite por IP; etapa do cofre opcional com senha separada; pular; modo sem login; `user-status`; contrato página/painel; scripts sem pedir senha + `bash -n`) |
| Smoke HTTP do primeiro acesso (banco vazio, cookies reais, CSRF) | servidor SQLite **18/18**; servidor Elasticsearch simulado **18/18** |
| Smoke HTTP de regressão (bancos semeados da 2.4.0) | servidor SQLite **42/42**; servidor Elasticsearch simulado **49/49** |
| Chromium headless — servidor real do harness (1366×900, execuções sequenciais) | fluxo **inicializar cofre** (SQLite) **17/17** e fluxo **pular** (Elasticsearch simulado) **18/18**: assistente em `/`, `/dashboard`, `/login`; 401 `setup_required`; cartão sem estouro; senha curta e confirmação divergente recusadas; política/medidor; criação → etapa 2 com sessão aberta; 409; senha do cofre igual à de login recusada; painel na Visão executiva com aviso único; botão do aviso abre Configurações → Cofre; logout → login normal; **0 erros JavaScript, 0 `console.error`** |
| Chromium headless — prévia (file://) | 1ª tela no assistente (painel oculto, `pv-locked`), chip "Prévia · dados ilustrativos", 12+ caracteres, etapa do cofre avulsa, painel (5/5); **apresentação** com a prévia 2.4.1 embutida (cópia de teste): login automático por `#lgUser`/`#lgPass`/`#lgConfirm` + `requestSubmit`, `pv-locked` e `showPage` em KEV, Configurações e Visão executiva, sem etapa do cofre nem aviso no iframe (3/3); **0 erros JavaScript** |
| `python -m compileall cti tests` | aprovado |
| `bash -n` em todos os `.sh` | aprovado |
| Sintaxe JavaScript (login/assistente, dashboard, prévia) | aprovada (`new Function` em cada bloco `<script>`) |
| Busca do termo proibido (texto, hexadecimal e base64) | nenhuma ocorrência (pasta de trabalho, ZIP extraído, ZIP, prévia e capturas) |

Capturas (fora do ZIP): `shots/v241_primeiro_acesso.png` (etapa 1), `shots/v241_primeiro_acesso_cofre.png` (etapa 2), `shots/v241_primeiro_acesso_preview.png` (prévia), além de `v241_painel_pos_assistente_vault.png`, `v241_painel_pos_assistente_skip.png`, `v241_preview_painel.png` e `v241_preview_na_apresentacao.png`.

Reexecute no ambiente-alvo com as bibliotecas reais:

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pytest -q                                   # backend SQLite
CTI_TEST_STORAGE=elasticsearch .venv/bin/python -m pytest -q    # backend Elasticsearch SIMULADO (cluster falso em memória)
.venv/bin/python -m pytest -q tests/test_first_run.py           # primeiro acesso (v2.4.1)
```

## Pacote

* ZIP `CTI_v2.4.1_Multiplataforma.zip` com `SHA256SUMS` interno; `CTI_v2.4.1_SHA256SUMS.txt` (ZIP + prévia) ao lado.
* Excluídos: `.venv`, `__pycache__`, `.pytest_cache`, `data/*.db`, `.env`, `logs`, `run`, certificados/chaves.
* `unzip -t` sem erros; `SHA256SUMS` conferido na cópia extraída.

## O que é simulado

* uvicorn/FastAPI/pydantic/pytest/Streamlit: *shims* do harness; o servidor HTTP do harness expõe o app por HTTP real para o smoke e o Chromium.
* Elasticsearch 8.x / OpenSearch 2.x: cluster falso em memória (`tests/fake_es.py`); demais integrações como na 2.4.0.
* A prévia (`CTI_v2.4.1_Dashboard_Preview.html`) usa respostas gravadas do servidor do harness com banco fictício; o assistente da prévia é ilustrativo (sem backend).

## Pendente no ambiente-alvo

* PowerShell/Windows real: `install_windows.ps1` e `scripts/start_windows.ps1` (consulta `user-status --json`, mensagem do primeiro acesso, `-NoBrowser`, abertura do navegador por `Start-Process`) só tiveram conferência estática (presença das chamadas no `.ps1`).
* Abertura real do navegador por `xdg-open` e execução real do `start_ubuntu.sh` com uvicorn/Streamlit instalados.
* uvicorn/FastAPI reais (cabeçalhos e cookies do bootstrap) — conferidos com o substituto do harness.
* Demais pendências da 2.4.0 (Elasticsearch/OpenSearch, Shodan, TAXII, Falcon, Wazuh, binários ProjectDiscovery reais) continuam valendo.
