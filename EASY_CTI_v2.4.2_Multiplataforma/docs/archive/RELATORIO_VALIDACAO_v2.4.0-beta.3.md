# Relatório de validação — CTI 2.4.0-beta.3 (v2.4.0, etapa 3 de 4)

Data: 16/12/2026. Projeto pessoal; todos os dados de teste são fictícios (exemplo-marca.com, Empresa Exemplo Ltda, example.com, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).

Ambiente de construção **sem rede** e sem `pip`: FastAPI, pydantic, pytest, uvicorn e Streamlit substituídos por *shims* compatíveis do harness (fora do pacote). **Elasticsearch/OpenSearch, Shodan, servidor TAXII remoto, feeds RSS/CSV/JSON, CrowdStrike Falcon e Wazuh foram exercitados só por simulação** (`tests/fake_es.py`, `tests/fake_ext.py`) — nenhuma validação real contra esses serviços foi feita.

## Resumo

| Verificação | Resultado |
|---|---|
| Etapas anteriores | beta.1: 357 testes (356 ok) · beta.2: 367 testes (366 ok) — ver `docs/archive/RELATORIO_VALIDACAO_v2.4.0-beta.*.md` |
| Suíte 2.4.0-beta.3 — backend **SQLite** (pasta de trabalho) | 384 testes; **383 aprovados**; 1 falha ambiental conhecida (`test_runtime_doctor_without_port_probe`: uvicorn/streamlit ausentes) |
| Suíte 2.4.0-beta.3 — backend **Elasticsearch simulado** (suíte inteira, paridade SQLite × cluster por tabela ao fim de cada teste) | 384 testes; **383 aprovados**; mesma falha ambiental |
| `test_sharing.py` no backend **OpenSearch simulado** | 17 testes; **17 aprovados** |
| Suíte a partir do ZIP extraído em pasta limpa | SQLite: 384 testes, 383 aprovados (mesma falha ambiental) · Elasticsearch simulado: 384 testes, 383 aprovados (mesma falha ambiental) |
| Testes novos (etapa 3) | `tests/test_sharing.py` (17, contratos SIMULADOS) + `tests/fake_ext.py` (serviços falsos) |
| Smoke HTTP (cookies reais, login, CSRF, logout) | servidor SQLite **28/28**; servidor Elasticsearch simulado **35/35** (inclui feeds, importação TAXII, servidor TAXII com token e `application/taxii+json`, 401 sem token, teste Falcon/Wazuh simulados, fila, dry-run sem segredos, avistamentos) |
| QA no Chromium headless (15 áreas + 5 sub-áreas de Integrações + abas, cada botão) | 278 + 278 + 266 cliques (SQLite · Elasticsearch simulado · prévia); **0 erros JavaScript, 0 `console.error`, sem estouro horizontal em 1366/1920 px**; respostas 4xx/5xx todas justificadas em `docs/QA_FUNCIONAL_v2.4.0-beta.3.md` |
| `python -m compileall cti tests` | aprovado |
| `bash -n` em todos os `.sh` | aprovado |
| Sintaxe JavaScript (dashboard, login, prévia) | aprovada (`new Function` em cada bloco `<script>`) |
| Busca do termo proibido (nome de empregador/empresa real; texto, hexadecimal e base64) no pacote extraído, na prévia e nas capturas | nenhuma ocorrência |

## Testes automatizados novos (etapa 3)

* **`tests/test_sharing.py`** — política de saída anti-SSRF; cliente TAXII (mesma origem, `Accept`, paginação `next`, `added_after`, deduplicação pelo id STIX, proveniência, TLP/confiança, `x_cti_*` descartado, credencial redigida); RSS/CSV/JSON com mapeamento e pré-visualização; agendador; servidor TAXII (desligado por padrão, 401, token SHA-256, escopo, 406, TLP CLEAR/GREEN/AMBER-por-coleção/RED-nunca, vencidos e sem score fora, paginação, manifesto, revogação, sincronização); sincronização entre instâncias pelo próprio cliente; Falcon (OAuth2, 429, nuvens, fila com `prevent` reforçado, dry-run, envio, revisão de validade com remoção proposta, alertas → avistamentos); Wazuh (JWT, CDB, reinício só confirmado, indexador somente leitura com janela); permissões e auditoria; contrato do painel.

Reexecute no ambiente-alvo com as bibliotecas reais:

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pytest -q                                   # backend SQLite
CTI_TEST_STORAGE=elasticsearch .venv/bin/python -m pytest -q    # backend Elasticsearch SIMULADO (cluster falso em memória)
CTI_TEST_STORAGE=opensearch .venv/bin/python -m pytest -q tests/test_sharing.py
```

## QA funcional

Detalhes por área, botão e endpoint: `docs/QA_FUNCIONAL_v2.4.0-beta.3.md`. Capturas (1440 px, fora do ZIP): `shots/v240c_*.png` (etapa 3), `shots/v240b_*.png` (etapa 2), `shots/v240_*.png` (etapa 1).

## Pacote

* ZIP `CTI_v2.4.0-beta.3_Multiplataforma.zip` com `SHA256SUMS` interno; `CTI_v2.4.0-beta.3_SHA256SUMS.txt` (ZIP + prévia) ao lado.
* Excluídos: `.venv`, `__pycache__`, `.pytest_cache`, `data/*.db`, `.env`, `logs`, `run`, certificados/chaves.
* `unzip -t` sem erros; `sha256sum -c SHA256SUMS` conferido na cópia extraída.

## O que é simulado

* Elasticsearch 8.x / OpenSearch 2.x: cluster falso em memória (`tests/fake_es.py`).
* Servidor TAXII 2.1 remoto, feeds RSS/CSV/JSON, CrowdStrike Falcon (OAuth2, IOC Management, Alerts) e Wazuh (API do manager e indexador): `tests/fake_ext.py` — contratos escritos a partir da documentação pública conhecida, **validar com as versões instaladas**.
* Shodan, ransomware.live, SpiderFoot, ProjectDiscovery, nuclei, YARA: respostas/subprocessos simulados. uvicorn/FastAPI/pydantic/pytest/Streamlit: *shims*.
* A prévia (`CTI_v2.4.0-beta.3_Dashboard_Preview.html`) usa respostas gravadas do servidor do harness com banco fictício (chip "Prévia · dados ilustrativos").

## Pendente no ambiente-alvo

* TAXII 2.1 real de terceiros e entre duas instâncias reais (HTTPS com proxy reverso); `date_added` por coleção.
* CrowdStrike Falcon real: escopos do API client, campos de Alerts, regras de `prevent`/expiração por tipo, limites de taxa reais.
* Wazuh 4.x real: permissões RBAC da API, formato CDB, `PUT /manager/restart` em cluster, campos dos decodificadores no indexador.
* Elasticsearch/OpenSearch e Shodan reais (pendências das etapas 1 e 2); uvicorn/Streamlit reais; PowerShell/Windows real.
