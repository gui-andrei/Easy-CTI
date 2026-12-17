# Relatório de validação — CTI 2.4.0-beta.2 (v2.4.0, etapa 2 de 4)

Data: 16/12/2026. Projeto pessoal; todos os dados de teste são fictícios (exemplo-marca.com, Empresa Exemplo Ltda, example.com, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).

Ambiente de construção **sem rede** e sem `pip`: FastAPI, pydantic, pytest, uvicorn e Streamlit substituídos por *shims* compatíveis do harness (fora do pacote). **Elasticsearch/OpenSearch e Shodan foram exercitados só por um cluster simulado em memória (`tests/fake_es.py`) e HTTP simulado** — nenhuma validação real contra Elasticsearch, OpenSearch ou Shodan foi feita.

## Resumo

| Verificação | Resultado |
|---|---|
| Linha de base v2.3.0 (mesmo harness, cópia de trabalho) | 297 testes; 295 aprovados — 1 falha ambiental conhecida (`doctor` exige uvicorn/streamlit) + 1 porque o relatório herdado continha o termo proibido na própria linha da verificação (corrigido) |
| Etapa 1 (2.4.0-beta.1, pacote anterior) | 357 testes; 356 aprovados em SQLite e em Elasticsearch simulado (ver `docs/archive/RELATORIO_VALIDACAO_v2.4.0-beta.1.md`) |
| Suíte 2.4.0-beta.2 — backend **SQLite** (pasta de trabalho) | 367 testes; **366 aprovados**; 1 falha ambiental (a mesma da linha de base) |
| Suíte 2.4.0-beta.2 — backend **Elasticsearch simulado** (suíte inteira, com conferência de paridade por tabela, inclusive `kb_inferences` e `ioc_decay`) | 367 testes; **366 aprovados**; mesma falha ambiental |
| `test_inference_decay.py` no backend **OpenSearch simulado** | 10 testes; **10 aprovados** |
| Suíte a partir do ZIP extraído em pasta limpa | SQLite: 367 testes, **366 aprovados** · Elasticsearch simulado: 367 testes, **366 aprovados** (mesma falha ambiental nos dois) |
| Testes novos (etapa 2) | `test_inference_decay.py` (10) — etapa 1: `test_storage_es.py` (41, simulado), `test_shodan_exploits.py` (19, simulado) |
| Smoke HTTP (cookies reais, login, CSRF, logout) | servidor SQLite **16/16**; servidor Elasticsearch simulado **23/23** (`/health` = 2.4.0-beta.2, `/dashboard` 200 após login, `/api/storage/status` 200, busca global, KPIs, exploits, Honeyscore, regras/execução de inferência, decaimento com vencidos, feed CSV sem vencidos) |
| QA no Chromium headless (todas as 15 áreas + SpiderFoot + abas, cada botão, inclusive 🧠 Regras de inferência e ⏳ Decaimento) | 199 + 215 + 207 cliques (SQLite · Elasticsearch simulado · prévia); **0 falhas, 0 erros JavaScript, 0 `console.error`, sem estouro horizontal em 1366/1920 px** (44 telas por execução) |
| `python -m compileall cti tests` | aprovado |
| `bash -n` em todos os `.sh` | aprovado (12 scripts, inclusive `deploy/elasticsearch/criar_chave_cti.sh`) |
| Sintaxe JavaScript (dashboard, login, prévia) | aprovada (`new Function` em cada bloco `<script>`) |
| Busca do termo proibido (nome de empregador/empresa real, texto e hexadecimal) no pacote extraído, na prévia e nas capturas | nenhuma ocorrência |

## Testes automatizados novos (etapa 2)

* **`tests/test_inference_decay.py`** — regra IOC → grupo via malware (confiança menor, "inferido", nunca "confirmado" mesmo com 2 fontes, `x_cti_inferred` no bundle), proveniência com regra e arestas de origem, relação explícita vence, idempotência e retração, liga/desliga por regra (admin × analista 403), setor/país pelas vítimas alegadas com mínimo e sem encadeamento, meias-vidas por tipo e `valid_until`, vencidos fora dos feeds e do bundle, revalorização por avistamento, configuração e validação, rotas e contrato do dashboard.
* Testes da etapa 1 mantidos (ver `docs/archive/RELATORIO_VALIDACAO_v2.4.0-beta.1.md`).

Reexecute no ambiente-alvo com as bibliotecas reais:

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pytest -q                                   # backend SQLite
CTI_TEST_STORAGE=elasticsearch .venv/bin/python -m pytest -q    # backend Elasticsearch SIMULADO (cluster falso em memória)
```

## QA funcional

Detalhes por área, botão e endpoint, códigos esperados (cada um justificado) e as falhas encontradas/corrigidas: `docs/QA_FUNCIONAL_v2.4.0-beta.2.md`. Capturas (1440 px, fora do ZIP): `shots/v240b_grafo_inferido.png`, `shots/v240b_inferencia.png`, `shots/v240b_decaimento.png` (etapa 1: `shots/v240_*.png`).

## Pacote

* ZIP `CTI_v2.4.0-beta.2_Multiplataforma.zip` com `SHA256SUMS` interno; `CTI_v2.4.0-beta.2_SHA256SUMS.txt` (ZIP + prévia) ao lado.
* Excluídos: `.venv`, `__pycache__`, `.pytest_cache`, `data/*.db`, `.env`, `logs`, `run`, certificados/chaves (`deploy/elasticsearch/certs/`, `*.key`, `*.pem`, `*.crt`).
* `unzip -t` sem erros; `sha256sum -c SHA256SUMS` conferido na cópia extraída.

## O que é simulado

* Elasticsearch 8.x e OpenSearch 2.x: cluster falso em memória (`tests/fake_es.py`) nos testes, no servidor do harness e na gravação da prévia ("cti-lab-simulado", saúde VERDE).
* Shodan (API, Exploits, Honeyscore), ransomware.live, SpiderFoot, ProjectDiscovery, nuclei e compilação YARA: respostas/subprocessos simulados.
* uvicorn/FastAPI/pydantic/pytest/Streamlit: *shims* do harness.
* A prévia (`CTI_v2.4.0_Dashboard_Preview.html`) usa respostas gravadas do servidor do harness com banco fictício.

## Pendente no ambiente-alvo

* Inferência e decaimento foram exercitados só com dados fictícios do harness; calibrar meias-vidas e o mínimo de vítimas com dados reais.
* Elasticsearch 8.x real (Docker de laboratório e instalação nativa), Kibana, OpenSearch 2.x real, ILM/ISM em execução, permissões da API key de menor privilégio.
* Shodan Exploits API e Honeyscore reais (formato das respostas e consumo real de créditos por plano).
* uvicorn/Streamlit reais, PowerShell/Windows real.
* `test_runtime_doctor_without_port_probe` falha aqui só por falta de uvicorn/streamlit (falha ambiental conhecida desde a v2.1.1).
