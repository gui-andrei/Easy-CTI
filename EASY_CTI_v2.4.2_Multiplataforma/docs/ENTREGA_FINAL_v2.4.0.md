# Entrega final — CTI v2.4.0

Data: 16/12/2026. Projeto pessoal, sem vínculo com empregador ou empresa real: todos os exemplos são fictícios (exemplo-marca.com, Empresa Exemplo Ltda, example.com, faixas de documentação 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 e ASNs de documentação 64496–64511).

A v2.4.0 foi entregue em 4 etapas, cada uma testada e empacotada (`2.4.0-beta.1` → `2.4.0-beta.2` → `2.4.0-beta.3` → **`2.4.0`**). Atualização aditiva: bancos da v2.3.0 continuam funcionando; o padrão continua SQLite.

## 1. Implementado por etapa

| Etapa | Versão | Entregue | Documentação |
|---|---|---|---|
| 1 | 2.4.0-beta.1 | Elasticsearch 8.x (principal recomendado) e OpenSearch 2.x (alternativa) via REST puro; outbox transacional, índices com mapeamento explícito, aliases, ILM/ISM, ids idempotentes, evidência bruta aparada; migração `storage-migrate` (dry-run, retomável, verificada, nunca apaga o SQLite); ⚙️ Configurações › 🗄️ Banco de dados; 🔎 Buscar em tudo; laboratório Docker; Shodan Exploits (metadados) e Honeyscore; nova ordem da fila "Corrigir primeiro" | `docs/ELASTICSEARCH.md`, `docs/SHODAN.md` |
| 2 | 2.4.0-beta.2 | Inferência explicável (3 regras, relações "inferido" tracejadas, nunca "confirmado", retração automática) e decaimento de IOCs por tipo (meia-vida, `valid_until`, vencidos fora de feeds/exportações, revalorização) | `docs/INFERENCIA_E_DECAIMENTO.md` |
| 3 | 2.4.0-beta.3 | Cliente TAXII 2.1 e feeds RSS/CSV/JSON (mapeamento, proveniência, agendamento); servidor TAXII 2.1 somente leitura (tokens SHA-256, TLP, vencidos fora); CrowdStrike Falcon e Wazuh com fila de aprovação e dry-run; avistamentos; política de saída anti-SSRF | `docs/TAXII.md`, `docs/CROWDSTRIKE.md`, `docs/WAZUH.md` |
| 4 | **2.4.0** | **tlsx** (postura TLS → achados na fila, histórico, score opcional), **uncover** (passivo multi-motor, "visto por <motor>", créditos), **asnmap** (só sugere escopo), **vulnx** (sucessor do cvemap: KEV/EPSS/CVSS/PoC/template nuclei na fila), **notify** (desligado por padrão; Teams/Slack/Discord/e-mail); cards e sub-áreas no painel; opções nos instaladores; QA final e documentação de entrega; versão 2.4.0 em todo o pacote | `docs/PROJECTDISCOVERY.md` |

### Etapa 4 em detalhe

* Módulos: `cti/tlsx_posture.py`, `cti/uncover.py`, `cti/asnmap.py`, `cti/vulnx.py`, `cti/notify.py`; rotas em `cti/pd_api.py`; `cti/pdtools.py` ganhou as 5 ferramentas, `private_files()` (pasta 0700 + arquivos 0600 apagados ao terminar) e `extra_env` (segredos fora da linha de comando).
* Gatilhos do notify: `active_findings._flow` e tlsx (achado crítico **novo**), `news`/`social`/`underground` (item 🆕 de risco alto) e `sightings.record` (Falcon/Wazuh) — sempre por `emit_safe`, que nunca interrompe a coleta.
* `active_findings.persist` aceita `covered_assets` (corrigido só nos hosts verificados) e `new_out` (ids novos); `prioritize`/`recommendation` conhecem o tipo `tls`; `enrich` chama o vulnx (opcional, silencioso sem binário); o score dos achados ativos ignora a evidência `tlsx` (o TLS tem desconto próprio, opcional).
* Painel: card 🧰 ProjectDiscovery (estado, caminho, **Testar**, Abrir) em 🔌 Integrações; sub-áreas 🔐 TLS e superfície (abas tlsx, uncover, asnmap, vulnx) e 🔔 Notificações; selo 🧪 "template nuclei disponível" e linha do vulnx na fila "Corrigir primeiro"; credenciais novas no cofre (`PDCP_API_KEY`, `UNCOVER_*`, `NOTIFY_*`).
* Endpoints novos: ver `RELEASE_NOTES_v2.4.0.md` (Etapa 4 › Endpoints novos); comando novo `python -m cti pd-status [--versao] [--json]`.

## 2. Testes automatizados

| Execução | Resultado |
|---|---|
| Suíte completa — backend **SQLite** (pasta de trabalho) | 396 testes; **395 aprovados** no ZIP extraído (pasta de trabalho: 395 testes / 394 ok antes do último teste, `pd-status`; `test_pd_extra.py` 12/12 depois); 1 falha ambiental conhecida (`test_runtime_doctor_without_port_probe`: uvicorn/streamlit ausentes) |
| Suíte completa — backend **Elasticsearch simulado** (paridade SQLite × cluster ao fim de cada teste) | 396 testes; **395 aprovados** no ZIP extraído (pasta de trabalho: 395 / 394 ok); mesma falha ambiental |
| `test_pd_extra.py` + `test_sharing.py` — backend **OpenSearch simulado** | `test_pd_extra.py` **12/12** e `test_sharing.py` **17/17** (pasta de trabalho e ZIP extraído) |
| Suíte a partir do **ZIP extraído** em pasta limpa — SQLite · Elasticsearch simulado | SQLite **395/396** · Elasticsearch simulado **395/396** · OpenSearch simulado 12/12 + 17/17 (mesma falha ambiental) |
| Testes novos da etapa 4 | `tests/test_pd_extra.py` (12 testes, subprocesso SIMULADO por `tests/fake_pd4.py`) |

Única falha em todas as execuções: `test_runtime_doctor_without_port_probe` — **ambiental** (uvicorn/Streamlit reais ausentes no ambiente de construção; passa com as dependências reais). Linha de base: v2.3.0 297 testes → beta.1 357 → beta.2 367 → beta.3 384 → **2.4.0 396**.

Cobertura da etapa 4: construção dos comandos (lista, sem shell), **nenhum segredo no argv** (chaves só no provider-config temporário 0600 ou no ambiente do processo; arquivos apagados depois), parsers tolerantes (linhas inválidas contadas), trava de escopo (tlsx: sem cofre/confirmação errada/fora do escopo → 403; hosts fora do escopo descartados; uncover recusa alvo fora do escopo e ASN sem faixas autorizadas; resultados fora do escopo descartados), **asnmap só sugere** (escopo inalterado; aceitar exige cofre + autorização completa), vulnx (objeto/lista/JSONL, cache, selo na fila e prioridade), **notify desligado por padrão**, limite por hora, deduplicação, redação (sem tokens/URL com query/evidência bruta; TLP:RED oculto), política de saída dos webhooks, binário ausente ("não encontrado"/"não enviado"), códigos HTTP e papéis (analista: 403 em toda ação), contrato painel → endpoints (tabela `E4` × rotas reais e botões ligados).

## 3. Smoke HTTP e QA no navegador

* **Smoke HTTP** (cookies reais, login, CSRF, logout): servidor SQLite **42/42**; servidor Elasticsearch simulado **49/49** — inclui tlsx (403 sem cofre e com confirmação errada, 200 autorizado), fila com TLS e selo vulnx, uncover (403 sem consultas externas / 200 "visto por"), uncover fora do escopo 403, asnmap só sugere (escopo inalterado), vulnx, notify (desligado por padrão no SQLite; teste "não enviado" sem webhook; "enviado — simulado" no servidor com webhooks fictícios), mensagens sem segredos.
* **Chromium headless** (execuções **sequenciais**; 15 áreas + 7 sub-áreas de Integrações + abas; cada botão clicado): **316 cliques** no servidor SQLite, **317** no servidor com Elasticsearch simulado e **305** na prévia (22 telas + abas), **0 falhas, 0 erros JavaScript, 0 `console.error`, sem estouro horizontal em 1366/1920 px** (62 telas medidas por execução); tour da prévia com 37 capturas sem erros. Detalhe por área → botão → endpoint → resultado em `docs/QA_FUNCIONAL_v2.4.0.md`.

## 4. Falhas encontradas e correções (etapa 4)

| Falha | Correção |
|---|---|
| `asnmap.suggestions()` abria a conexão do escopo dentro da conexão das sugestões → `database is locked` | leitura das linhas antes de calcular a situação no escopo (conexões sequenciais) |
| Conferência 0600/0700 falhava no volume de trabalho (o sistema de arquivos montado ignora `chmod`) | código confirmado num sistema de arquivos POSIX (0600/0700); o teste só confere permissões onde o FS as respeita |
| Itens "corrigido" que voltam a aparecer: o smoke esperava "corrigido" após nova varredura | comportamento correto mantido (volta a **novo** com `reapareceu_em`); smoke ajustado |
| Configuração do notify com webhook recusado pela política de saída derrubava o envio com exceção | vira situação **erro** explicada, registrada e auditada |
| Chromium headless travou o renderizador nas verificações finais da 1ª execução longa do QA | roteiro grava o resultado parcial antes das verificações finais e usa tempo limite por avaliação; execução repetida do zero |

Correções das etapas 1–3: `docs/archive/RELATORIO_VALIDACAO_v2.4.0-beta.1.md`, `…-beta.2.md`, `…-beta.3.md`.

## 5. Integrações — funcionais × dependentes de credencial

| Integração | Sem credencial | Com credencial (pendente no ambiente-alvo) |
|---|---|---|
| SQLite, painel, login, cofre, grafo STIX, inferência, decaimento, YARA, fila de aprovação, servidor TAXII | **funcionais** localmente | — |
| Elasticsearch/OpenSearch | — | `ELASTICSEARCH_API_KEY` (laboratório Docker incluído) |
| Shodan (API, Exploits, Honeyscore) | InternetDB gratuito | `SHODAN_API_KEY` |
| Feeds TAXII/RSS/CSV/JSON | feeds públicos | `FEED_CREDENTIAL_1…6` |
| CrowdStrike Falcon · Wazuh | — | `FALCON_CLIENT_CREDENTIALS` · `WAZUH_API_CREDENTIALS`/`WAZUH_INDEXER_CREDENTIALS` |
| tlsx | **funcional** com o binário (sem chave) — ativo, exige escopo autorizado | — |
| uncover | — | `SHODAN_API_KEY` e/ou `UNCOVER_*` (créditos dos motores) |
| asnmap | — | `PDCP_API_KEY` (gratuita) |
| vulnx | funcional com o binário (limites de taxa menores) | `PDCP_API_KEY` opcional |
| notify | — (desligado por padrão) | `NOTIFY_TEAMS_WEBHOOK`/`NOTIFY_SLACK_WEBHOOK`/`NOTIFY_DISCORD_WEBHOOK`/`NOTIFY_SMTP_CREDENTIALS` |

## 6. O que é simulado nesta entrega

* Elasticsearch/OpenSearch: cluster falso em memória (`tests/fake_es.py`).
* TAXII remoto, feeds, CrowdStrike Falcon e Wazuh: `tests/fake_ext.py`.
* subfinder, dnsx, naabu, httpx, nuclei (harness) e **tlsx, uncover, asnmap, vulnx e notify**: subprocesso simulado (`tests/fake_pd4.py`); Shodan, ransomware.live, SpiderFoot, KEV/EPSS/NVD: respostas simuladas.
* FastAPI/pydantic/pytest/uvicorn/Streamlit: *shims* do harness (sem rede e sem `pip` no ambiente de construção).
* A prévia `CTI_v2.4.0_Dashboard_Preview.html` usa respostas gravadas do servidor do harness com banco **fictício** (chip "Prévia · dados ilustrativos"; qualquer usuário e senha entram).

Nenhuma integração externa foi validada de verdade: opções e campos foram conferidos na documentação pública — **validar com as versões instaladas**.

## 7. Como executar

**Ubuntu 22.04/24.04**

```bash
chmod +x install_ubuntu.sh *_ubuntu.sh scripts/*_ubuntu.sh
./install_ubuntu.sh                          # opcional: --install-projectdiscovery (10 ferramentas) ou --install-pd-extras (tlsx, uncover, asnmap, vulnx, notify)
./start_ubuntu.sh
# abra http://127.0.0.1:8091/login → "Criar administrador" (ou: python -m cti user-add --admin)
```

**Windows 10/11/Server (PowerShell)**

```powershell
.\install_windows.ps1                        # opcional: -InstallProjectDiscovery ou -InstallProjectDiscoveryExtras
.\start_windows.cmd
# abra http://127.0.0.1:8091/login → "Criar administrador"
```

Os instaladores **só instalam** as ferramentas (releases oficiais com SHA-256 conferido); nenhuma varredura, consulta ou notificação é executada.

**Atualizar uma instalação anterior (dados preservados)**

```bash
./scripts/migrate_ubuntu.sh /caminho/da/versao/anterior      # Windows: .\scripts\migrate_windows.ps1 -SourcePath C:\caminho\anterior
```

**Laboratório Elasticsearch (Docker Compose) e migração**

```bash
cd deploy/elasticsearch && docker compose up -d && docker compose ps     # es01 e kibana "healthy" (1–3 min), portas só em 127.0.0.1
./criar_chave_cti.sh init                                               # chave temporária → cofre (ELASTICSEARCH_API_KEY)
cd ../.. && python -m cti storage-init --to elasticsearch
python -m cti storage-migrate --from sqlite --to elasticsearch --dry-run
python -m cti storage-migrate --from sqlite --to elasticsearch          # idempotente, retomável, verificada; nunca apaga o SQLite
# .env: CTI_STORAGE_BACKEND=elasticsearch e reinicie (ou use ⚙️ Configurações › 🗄️ Banco de dados)
```

Instalação nativa (Windows/Ubuntu), heap da JVM, licença e OpenSearch: `docs/ELASTICSEARCH.md`.

**Primeiros passos da etapa 4:** abra o cofre em ⚙️ Configurações e cadastre `PDCP_API_KEY` (asnmap/vulnx), chaves do uncover e, se quiser alertas, os webhooks `NOTIFY_*`; registre o escopo com autorização formal antes do tlsx; em 🔔 Notificações ligue a chave geral, os eventos e os canais e use **Enviar teste**. Uso pessoal não dispensa autorização: ativos de terceiros ou da sua organização exigem autorização formal do responsável pelos ativos.

**Testes no ambiente-alvo**

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pytest -q                                   # SQLite
CTI_TEST_STORAGE=elasticsearch .venv/bin/python -m pytest -q    # Elasticsearch SIMULADO
CTI_TEST_STORAGE=opensearch .venv/bin/python -m pytest -q tests/test_sharing.py tests/test_pd_extra.py
```

## 8. Não testado no ambiente de construção

* Binários reais do tlsx, uncover, asnmap, vulnx e notify (e das ferramentas da v2.3.0); motores reais do uncover e seus créditos; webhooks reais de Teams/Slack/Discord e SMTP.
* Elasticsearch/OpenSearch reais, Shodan, TAXII de terceiros, CrowdStrike Falcon e Wazuh reais.
* uvicorn/Streamlit reais, PowerShell/Windows real, downloads dos instaladores.

## 9. Roadmap v2.5

Ideias (não comprometidas) em `docs/ROADMAP.md`: leitura nativa no cluster pelas telas legadas e reindexação automatizada; katana/cdncheck autorizados; digest diário no notify; regras de inferência adicionais e MISP somente leitura; Sentinel/Defender pela mesma fila de aprovação; SSO opcional e papéis mais finos; validação com binários e serviços reais em laboratório isolado.

## 10. Arquivos entregues

| Arquivo | Conteúdo |
|---|---|
| `CTI_v2.4.0_Multiplataforma.zip` | pacote Windows + Linux com `SHA256SUMS` interno (sem `.venv`, `__pycache__`, `.pytest_cache`, `data/*.db`, `.env`, logs, certificados/chaves) |
| `CTI_v2.4.0_SHA256SUMS.txt` | SHA-256 do ZIP e da prévia |
| `CTI_v2.4.0_Dashboard_Preview.html` | prévia estática (login primeiro; chip "Prévia · dados ilustrativos") |
| `shots/tour_v240/` · `shots/v240_00_todas_as_telas.png` | tour de capturas em ordem de menu (login primeiro) e folha de contato |
| `docs/QA_FUNCIONAL_v2.4.0.md` · `RELATORIO_VALIDACAO.md` · `docs/TEST_MATRIX.md` | QA por área/botão/endpoint, relatório de validação e matriz de testes |
