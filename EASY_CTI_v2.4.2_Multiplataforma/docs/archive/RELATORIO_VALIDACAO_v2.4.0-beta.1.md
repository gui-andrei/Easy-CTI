# Relatório de validação — CTI 2.4.0-beta.1 (v2.4.0, etapa 1 de 4)

Data: 16/12/2026. Projeto pessoal; todos os dados de teste são fictícios (exemplo-marca.com, Empresa Exemplo Ltda, example.com, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).

Ambiente de construção **sem rede** e sem `pip`: FastAPI, pydantic, pytest, uvicorn e Streamlit substituídos por *shims* compatíveis do harness (fora do pacote). **Elasticsearch/OpenSearch e Shodan foram exercitados só por um cluster simulado em memória (`tests/fake_es.py`) e HTTP simulado** — nenhuma validação real contra Elasticsearch, OpenSearch ou Shodan foi feita.

## Resumo

| Verificação | Resultado |
|---|---|
| Linha de base v2.3.0 (mesmo harness, cópia de trabalho) | 297 testes; 295 aprovados — 1 falha ambiental conhecida (`doctor` exige uvicorn/streamlit) + 1 porque o relatório herdado continha o termo proibido na própria linha da verificação (corrigido) |
| Suíte 2.4.0-beta.1 — backend **SQLite** (pasta de trabalho) | 357 testes; **356 aprovados**; 1 falha ambiental (a mesma da linha de base) |
| Suíte 2.4.0-beta.1 — backend **Elasticsearch simulado** (`CTI_TEST_STORAGE=elasticsearch`, suíte inteira; ao fim de cada teste: fila do outbox vazia, nenhuma recusa e nº de documentos = nº de linhas por tabela de inteligência) | 357 testes; **356 aprovados**; mesma falha ambiental |
| Grupos no backend **OpenSearch simulado** (`CTI_TEST_STORAGE=opensearch`: conhecimento, achados ativos, YARA, Shodan, ransomware.live, notícias, redes sociais, vazamentos, SpiderFoot, postura) | 170 testes; **170 aprovados** |
| Suíte a partir do ZIP extraído em pasta limpa | SQLite: 357 testes, **356 aprovados** · Elasticsearch simulado: 357 testes, **356 aprovados** (mesma falha ambiental nos dois) |
| Testes novos | `test_storage_es.py` (41, **simulado**), `test_shodan_exploits.py` (19, **simulado**) |
| Smoke HTTP (cookies reais, login, CSRF, logout) | servidor SQLite **14/14**; servidor Elasticsearch simulado **19/19** (`/health` = 2.4.0-beta.1, `/dashboard` 200 após login, `/api/storage/status` 200, busca global, KPIs, exploits sem código, Honeyscore, flush, dry-run) |
| QA no Chromium headless (todas as 15 áreas + SpiderFoot + abas, cada botão) | 175 + 194 + 194 cliques (SQLite · Elasticsearch simulado · prévia); **0 falhas, 0 erros JavaScript, 0 `console.error`, sem estouro horizontal em 1366/1920 px** (44 telas por execução) |
| `python -m compileall cti tests` | aprovado |
| `bash -n` em todos os `.sh` | aprovado (12 scripts, inclusive `deploy/elasticsearch/criar_chave_cti.sh`) |
| Sintaxe JavaScript (dashboard, login, prévia) | aprovada (`new Function` em cada bloco `<script>`) |
| Busca do termo proibido (nome de empregador/empresa real, texto e hexadecimal) no pacote extraído, na prévia e nas capturas | nenhuma ocorrência |

## Testes automatizados novos (todos simulados e rotulados)

* **`tests/test_storage_es.py`** — ILM/ISM, modelos com mapeamento explícito (`keyword`/`text`/`date`/`ip`/`nested`, `dynamic: false`), aliases de leitura/escrita, idempotência do `storage-init`; outbox com `refresh=wait_for`, versão externa e ids determinísticos; cluster fora do ar e retomada; dead-letter × nova tentativa; nada gravado sem `storage-init`; *rollover*; evidência bruta aparada; migração (dry-run, contagens, retenção, verificação, idempotência, `--reset`, nunca apaga o SQLite, retomada, versão mais nova preservada); `search_after`; agregações; busca global e do grafo; troca de backend; credenciais do cofre (API key e usuário/senha) e redação; TLS (padrão, CA, opção explícita com aviso, erro TLS); validação de URL (sem SSRF); 403/429/5xx/cluster vermelho com mensagens em pt-BR; rotas `/api/storage/*` e `/api/search` (admin × analista, 409 no SQLite); CLI `storage-*`; botões do dashboard × rotas reais.
* **`tests/test_shodan_exploits.py`** — só metadados (o campo `code` nunca é guardado, devolvido nem indexado), links por fonte, cache/TTL, limite local de créditos e de CVEs por execução, 401/402/403/404/429 sem vazar a chave, limites do Honeyscore, explicação sem alterar o risco do IP, nova ordem da fila "Corrigir primeiro", enriquecimento dos achados, rotas da API, cache no Elasticsearch simulado.
* Ajustados: `test_knowledge.py` (backends implementados), `test_active.py` (nova numeração da fila), `test_v110.py` (termos proibidos por SHA-256; cofre legado com verificador sintético), testes que citavam a versão/arquivos do dashboard (2.4.0).

Reexecute no ambiente-alvo com as bibliotecas reais:

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pytest -q                                   # backend SQLite
CTI_TEST_STORAGE=elasticsearch .venv/bin/python -m pytest -q    # backend Elasticsearch SIMULADO (cluster falso em memória)
```

## QA funcional

Detalhes por área, botão e endpoint, códigos esperados (cada um justificado) e as falhas encontradas/corrigidas: `docs/QA_FUNCIONAL_v2.4.0-beta.1.md`. Capturas (1440 px, fora do ZIP): `shots/v240_banco_de_dados.png`, `shots/v240_busca_global.png`, `shots/v240_exploits.png`, `shots/v240_honeyscore.png`.

## Pacote

* ZIP `CTI_v2.4.0-beta.1_Multiplataforma.zip` com `SHA256SUMS` interno; `CTI_v2.4.0-beta.1_SHA256SUMS.txt` (ZIP + prévia) ao lado.
* Excluídos: `.venv`, `__pycache__`, `.pytest_cache`, `data/*.db`, `.env`, `logs`, `run`, certificados/chaves (`deploy/elasticsearch/certs/`, `*.key`, `*.pem`, `*.crt`).
* `unzip -t` sem erros; `sha256sum -c SHA256SUMS` conferido na cópia extraída.

## O que é simulado

* Elasticsearch 8.x e OpenSearch 2.x: cluster falso em memória (`tests/fake_es.py`) nos testes, no servidor do harness e na gravação da prévia ("cti-lab-simulado", saúde VERDE).
* Shodan (API, Exploits, Honeyscore), ransomware.live, SpiderFoot, ProjectDiscovery, nuclei e compilação YARA: respostas/subprocessos simulados.
* uvicorn/FastAPI/pydantic/pytest/Streamlit: *shims* do harness.
* A prévia (`CTI_v2.4.0_Dashboard_Preview.html`) usa respostas gravadas do servidor do harness com banco fictício.

## Pendente no ambiente-alvo

* Elasticsearch 8.x real (Docker de laboratório e instalação nativa), Kibana, OpenSearch 2.x real, ILM/ISM em execução, permissões da API key de menor privilégio.
* Shodan Exploits API e Honeyscore reais (formato das respostas e consumo real de créditos por plano).
* uvicorn/Streamlit reais, PowerShell/Windows real.
* `test_runtime_doctor_without_port_probe` falha aqui só por falta de uvicorn/streamlit (falha ambiental conhecida desde a v2.1.1).
