# Relatório de validação — CTI v2.4.0

Data: 16/12/2026. Projeto pessoal; todos os dados de teste são fictícios (exemplo-marca.com, Empresa Exemplo Ltda, example.com, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, ASNs de documentação).

Ambiente de construção **sem rede** e sem `pip`: FastAPI, pydantic, pytest, uvicorn e Streamlit substituídos por *shims* compatíveis do harness (fora do pacote). **Elasticsearch/OpenSearch, Shodan, servidor TAXII remoto, feeds, CrowdStrike Falcon, Wazuh e as ferramentas ProjectDiscovery (subfinder, dnsx, naabu, httpx, nuclei, tlsx, uncover, asnmap, vulnx, notify) foram exercitados só por simulação** (`tests/fake_es.py`, `tests/fake_ext.py`, `tests/fake_pd4.py` e simuladores do harness) — nenhuma validação real contra esses serviços/binários foi feita.

## Resumo

| Verificação | Resultado |
|---|---|
| Etapas anteriores | beta.1: 357 testes (356 ok) · beta.2: 367 (366 ok) · beta.3: 384 (383 ok) — `docs/archive/RELATORIO_VALIDACAO_v2.4.0-beta.*.md` |
| Suíte 2.4.0 — backend **SQLite** (pasta de trabalho) | 396 testes; **395 aprovados** no ZIP extraído (pasta de trabalho: 395 testes / 394 ok antes do último teste, `pd-status`; `test_pd_extra.py` 12/12 depois); 1 falha ambiental conhecida (`test_runtime_doctor_without_port_probe`: uvicorn/streamlit ausentes) |
| Suíte 2.4.0 — backend **Elasticsearch simulado** (paridade SQLite × cluster por tabela ao fim de cada teste) | 396 testes; **395 aprovados** no ZIP extraído (pasta de trabalho: 395 / 394 ok); mesma falha ambiental |
| `test_pd_extra.py` + `test_sharing.py` — backend **OpenSearch simulado** | `test_pd_extra.py` **12/12** e `test_sharing.py` **17/17** (pasta de trabalho e ZIP extraído) |
| Suíte a partir do ZIP extraído em pasta limpa | SQLite **395/396** · Elasticsearch simulado **395/396** · OpenSearch simulado 12/12 + 17/17 (mesma falha ambiental) |
| Testes novos (etapa 4) | `tests/test_pd_extra.py` (12, subprocesso SIMULADO) + `tests/fake_pd4.py` (executor falso) |
| Smoke HTTP (cookies reais, login, CSRF, logout) | servidor SQLite **42/42**; servidor Elasticsearch simulado **49/49** (inclui tlsx com travas, fila com TLS e selo vulnx, uncover/asnmap/vulnx, notify desligado por padrão e Enviar teste, mensagens sem segredos) |
| QA no Chromium headless (15 áreas + 7 sub-áreas de Integrações + abas, cada botão; execuções sequenciais) | **316 cliques** no servidor SQLite, **317** no servidor com Elasticsearch simulado e **305** na prévia (22 telas + abas), **0 falhas, 0 erros JavaScript, 0 `console.error`, sem estouro horizontal em 1366/1920 px** (62 telas medidas por execução); tour da prévia com 37 capturas sem erros; respostas 4xx/5xx todas justificadas em `docs/QA_FUNCIONAL_v2.4.0.md` |
| `python -m compileall cti tests` | aprovado |
| `bash -n` em todos os `.sh` | aprovado |
| Sintaxe JavaScript (dashboard, login, prévia) | aprovada (`new Function` em cada bloco `<script>`) |
| Busca do termo proibido (nome de empregador/empresa real; texto, hexadecimal e base64) no pacote extraído, no ZIP, na prévia e nas capturas | nenhuma ocorrência (517 arquivos: pasta de trabalho, ZIP extraído, prévia, capturas e saídas do QA) |

## Testes automatizados novos (etapa 4)

* **`tests/test_pd_extra.py`** — tlsx (comando, parser, achados, travas do perfil ativo, escopo, histórico por host verificado, fila, score opcional desligado, binário ausente), uncover (segredos fora do argv/ambiente, arquivos temporários apagados, sintaxe por motor, motores sem chave, resultados fora do escopo descartados, "visto por", cota diária, consultas externas, ASN), asnmap (só sugere; aceitar exige cofre e autorização), vulnx (formatos, cache, códigos HTTP, selo "template nuclei disponível" e prioridade), notify (desligado por padrão, validação, redação, TLP:RED, deduplicação, limite por hora, teste, erro redigido, binário ausente, política de saída, gatilho por achado crítico novo), permissões e contrato do painel.

Reexecute no ambiente-alvo com as bibliotecas reais:

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pytest -q                                   # backend SQLite
CTI_TEST_STORAGE=elasticsearch .venv/bin/python -m pytest -q    # backend Elasticsearch SIMULADO (cluster falso em memória)
CTI_TEST_STORAGE=opensearch .venv/bin/python -m pytest -q tests/test_sharing.py tests/test_pd_extra.py
```

## QA funcional

Detalhes por área, botão e endpoint: `docs/QA_FUNCIONAL_v2.4.0.md`. Tour de capturas da prévia (1440 px, fora do ZIP): `shots/tour_v240/` (em ordem de menu, login primeiro) e folha de contato `shots/v240_00_todas_as_telas.png`.

## Pacote

* ZIP `CTI_v2.4.0_Multiplataforma.zip` com `SHA256SUMS` interno; `CTI_v2.4.0_SHA256SUMS.txt` (ZIP + prévia) ao lado.
* Excluídos: `.venv`, `__pycache__`, `.pytest_cache`, `data/*.db`, `.env`, `logs`, `run`, certificados/chaves.
* `unzip -t` sem erros; `sha256sum -c SHA256SUMS` conferido na cópia extraída.

## O que é simulado

* Elasticsearch 8.x / OpenSearch 2.x: cluster falso em memória (`tests/fake_es.py`).
* Servidor TAXII 2.1 remoto, feeds RSS/CSV/JSON, CrowdStrike Falcon e Wazuh: `tests/fake_ext.py`.
* tlsx, uncover, asnmap, vulnx e notify: `tests/fake_pd4.py` (saídas no formato documentado); subfinder, dnsx, naabu, httpx, nuclei, Shodan, ransomware.live, SpiderFoot e YARA: respostas/subprocessos simulados. uvicorn/FastAPI/pydantic/pytest/Streamlit: *shims*.
* A prévia (`CTI_v2.4.0_Dashboard_Preview.html`) usa respostas gravadas do servidor do harness com banco fictício (chip "Prévia · dados ilustrativos").

## Pendente no ambiente-alvo

* Binários reais do tlsx (`version_enum`/`cipher_enum`), uncover (sintaxe por motor, créditos), asnmap (`PDCP_API_KEY`), vulnx (campos JSON) e notify (provider-config, SMTP); webhooks reais.
* TAXII 2.1 real de terceiros e entre duas instâncias reais; CrowdStrike Falcon e Wazuh 4.x reais.
* Elasticsearch/OpenSearch e Shodan reais; uvicorn/Streamlit reais; PowerShell/Windows real.
