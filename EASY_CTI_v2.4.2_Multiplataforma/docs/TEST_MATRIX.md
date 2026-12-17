# Matriz de testes — EASY CTI v2.4.2

## Testes automatizados e locais executados

- Suíte `pytest` (v2.3.0: veja a contagem atual em `RELATORIO_VALIDACAO.md`; até a v2.2.0 eram 209 testes — 175 herdados da v2.1.1 + 34 da v2.2.0): normalização, defang, correlação JSON/CSV, SQLite, classificação de risco, agente local, endpoints, conectores simulados, cofre, mascaramento, controle administrativo, scripts, External Security Posture e regressões multiplataforma da v2.1.0 e integração SpiderFoot (contrato simulado) e contrato do novo Monitoramento de marca (botões × rotas reais) da v2.2.0. Veja em `RELATORIO_VALIDACAO.md` como e onde a suíte foi executada nesta entrega.
- Compilação de todos os módulos Python.
- Sintaxe dos scripts Bash e pré-validação do instalador Ubuntu.
- v1.4.0: as 10 páginas do dashboard (incluindo Monitoramento de marca) foram executadas com interface simulada.
- v1.3.0: as 8 páginas do novo dashboard foram executadas com interface simulada; a renderização no navegador deve ser conferida no ambiente-alvo.
- Cofre real local: armazenamento criptografado, valor ausente de respostas e logs.
- Validação estrutural estática dos scripts PowerShell e controles essenciais.
- Smoke test real do inicializador Linux, saúde da API, redirecionamento `/`, dashboard HTML e documentação OpenAPI.

## Testes reais de integração tentados

- Shodan InternetDB e NVD foram chamados sem chave. O ambiente de construção respondeu HTTP 403, portanto conectividade externa real não foi validada.
- VirusTotal, Hybrid Analysis, OTX, AbuseIPDB e URLScan não foram chamados com credenciais reais porque nenhuma chave foi fornecida.
- O provedor externo de IA não foi chamado porque não havia endpoint, modelo e chave autorizados.

## Fora do ambiente de construção

- Instalação real por `apt` em Ubuntu 22.04/24.04.
- Execução dos scripts PowerShell em Windows/PowerShell.
- Validação com formatos reais exportados por CrowdStrike/Wazuh.
- Testes de APIs com quotas, permissões e chaves do usuário.

Esses itens devem ser executados no ambiente-alvo antes do uso operacional. Consulte também `RELATORIO_VALIDACAO.md` no pacote de entrega.

## v1.9.0

| Teste | Cobre |
|---|---|
| test_v190_sources.py | ThreatFox, URLhaus, Feodo (cache), DShield, CVE.org, cve.now, score, alertas (RSS/HTML/JSON), URL por .env, IODA/Cloudflare, Cert Spotter |
| test_api_v19.py | /api/alerts, /api/alerts/sources, /api/internet (409 com consultas desativadas, país inválido) |

## v2.0.0

| Teste | Cobre |
|---|---|
| test_external_posture.py | validação de domínio, CRUD de alvos, pontuação própria, ativos, DNS/TLS simulados, CVEs/portas simuladas, histórico e proteção quando consultas externas estão desativadas |

## v2.1.0

| Teste | Cobre |
|---|---|
| test_v211_runtime.py | versão, portas padrão distintas, bloqueio de porta duplicada, diagnóstico, detecção de porta ocupada, wrappers Windows/Linux, scripts de migração, redirecionamento e cabeçalhos do dashboard |


## v2.1.1

- Padrões de rede: host local, API 8091, Streamlit 8506 e acesso remoto bloqueado.
- Consultas externas habilitadas por padrão, sem credenciais embutidas.
- Regressão dedicada para confirmar `CTI_EXTERNAL_LOOKUPS=true` quando a variável não estiver definida.
- Verificação de que os scripts de inicialização corrigidos da v2.1.0 permanecem inalterados.


## v2.2.0 — SpiderFoot

Todos os testes abaixo são **testes de contrato simulados**: uma sessão HTTP falsa reproduz as respostas dos endpoints do SpiderFoot 4.0 (`/ping`, `/startscan`, `/scanstatus`, `/scanlist`, `/stopscan`, `/scanexportjsonmulti`, `/scaneventresults`, `/scancorrelations`). Nenhum deles contata um SpiderFoot real.

| Teste (tests/test_spiderfoot.py) | Cobre |
|---|---|
| normalização, fonte única, `/scaneventresults` | modelo JSON (id, source, timestamp, type, content, classification, evidence, confidence, metadata), mapeamento de tipos, falsos positivos e eventos brutos descartados, deduplicação, “confirmado” só com ≥ 2 fontes |
| política de URL | http(s) apenas, sem credenciais na URL, somente localhost/rede privada sem `CTI_SPIDERFOOT_ALLOW_REMOTE_URL` |
| perfis | passivo como padrão e sem módulos ativos, `Accept: application/json`, sem redirecionamentos, módulos fora do perfil (422) |
| perfil ativo | 403 sem flag, sem escopo, sem administrador ou sem confirmação (5 combinações); 200 com as três travas |
| escopo | CRUD com administrador (401/200/409/422/404), herança por subdomínio |
| API | status (200), desativado (409), URL bloqueada (409), SpiderFoot inacessível ou tempo limite (502), respostas inesperadas — HTML, JSON fora do contrato, redirecionamento, 401, 500 (502), recusa do SpiderFoot (400), estado/parada/lista (200/404/409/422), resultados e correlações (200/404/502), alternativa `/scaneventresults` |
| importação | domínios parecidos no monitoramento de marca com linha de base e 🆕, marcar como oficial, abrir takedown, IOCs no histórico com dedupe, contexto da postura, escaneamento em andamento (409) e importação parcial |
| migração | banco legado preservado e colunas novas adicionadas |
| cofre | `SPIDERFOOT_CREDENTIALS` enviado como autenticação digest e nunca retornado |
| CLI | `spiderfoot-scan` (passivo, bloqueio do ativo, desativado) e `spiderfoot-import` |
| dashboard HTML | cada rota da tabela `SF` existe na API com o mesmo método; botões com manipuladores; ações por linha; aba “Domínios parecidos (SpiderFoot)” |
| scripts | auxiliares só em loopback; instaladores e `requirements.txt` não dependem do SpiderFoot |

Fora do ambiente de construção: escaneamento real contra uma instância SpiderFoot 4.0, execução dos scripts auxiliares em Ubuntu/Windows reais e módulos que exigem chaves configuradas no SpiderFoot.


## v2.3.0 — base de conhecimento, ransomware.live, login, Meta, perfil ativo, ProjectDiscovery e nuclei

Testes marcados com **(simulado)** usam respostas/subprocessos falsos rotulados; nenhum contata APIs, SpiderFoot ou binários reais.

| Arquivo | Cobre |
|---|---|
| test_knowledge.py | IDs STIX determinísticos (UUIDv5 para SCOs), mesmo IOC → mesmo observável, validador STIX 2.1 mínimo (aceita válidos, rejeita quebrados), TLP padrão AMBER, autopopulação só com evidência explícita, CVE → `vulnerability`, regras confirmado/suspeito/não verificado, todo objeto/relação com relatório, proveniência ("De onde veio isso?"), avistamentos da correlação, migração idempotente e sem perda, banco legado, bundle STIX 2.1, importação ATT&CK (revogados ignorados, idempotente; amostra sintética), matriz direta × via ator/malware, camada do ATT&CK Navigator, códigos HTTP de `/api/knowledge/*`, investigação/correlação alimentando o grafo, interface de armazenamento (`cti/storage`), hashes do MalwareBazaar só mesclados quando a amostra é o IOC |
| test_ransomware_live.py **(simulado)** | PRO padrão com chave e cabeçalho `X-API-KEY`, alternativa v2 com aviso e 1 req/min por endpoint, 429 com `Retry-After`, limite local 60/min, parsers tolerantes e remoção de `.onion`, filtro de país/setor, IOCs só na PRO e validação do nome do grupo, respostas inesperadas, importação do grupo com vítimas "não verificado", busca de vazamentos usando a PRO, códigos HTTP de `/api/ransomware/*`, chave na allowlist do cofre |
| test_auth.py | scrypt com sal, 401 JSON/redirecionamento, bootstrap uma única vez e cookie HttpOnly/SameSite=Strict, erro genérico e bloqueio por usuário+IP, CSRF obrigatório, expiração por inatividade e absoluta, logout, papéis admin × analista, gestão de usuários e troca de senha, último admin protegido, login desligado só em loopback, CLI `user-add` |
| test_takedown.py (novos) | texto exato do template Meta e variáveis, validação dos dados do remetente (link HTTPS), valores vazios sem "None", `{alvo_url}` sem desarme × `{alvo}` desarmado, variável desconhecida recusada, migração idempotente preservando edições, contrato API/dashboard (`web_form`) |
| test_spiderfoot.py (ajustados) | padrões agora `true`; trava mantida (escopo, autorização válida, admin, confirmação + nome digitado); `CTI_SPIDERFOOT_ALLOW_ACTIVE=false` ainda bloqueia |
| test_active.py **(simulado)** | comando do nuclei em lista, sem shell, tags perigosas sempre excluídas (salvo opção), limites de taxa; executor real sem shell com cancelamento e tempo limite; JSONL do nuclei com linhas inválidas e redação; parsers subfinder/dnsx/naabu/httpx e candidatos a takeover; parser de banners; eventos ativos do SpiderFoot normalizados e filtrados pelo escopo; regras de CIDR (/22, /16), autorização vencida e janela; pipeline completo com escopo entre etapas e fila "Corrigir primeiro" (nuclei+KEV+ransomware primeiro); status novo → persistente → corrigido e diferença; ferramentas ausentes (alternativa SpiderFoot, "não encontrado"); cancelamento entre etapas; trava da API e papéis; score desligado por padrão e só validados; sonda "SpiderFoot não encontrado" |
| test_shodan.py **(simulado)** | chave nunca em logs/erros/auditoria, `/api-info`, parser tolerante de `/shodan/host`, busca com paginação, custo e confirmação de créditos, limite diário local, 401/402/403/429, alternativa InternetDB sem chave e opção desligada, risco e grafo com CVEs “indexadas”, escopo de `/dns/domain` e do Shodan Monitor, ausência de `/shodan/scan`, deduplicação e cruzamento com naabu, códigos HTTP e ids do dashboard |
| test_yara.py | geração por tipo de IOC (hash com `import "hash"` e filesize; domínio/URL/IP/e-mail como strings *refanged*), escape, filtro de IOCs genéricos, agregação por família no grafo, regras de terceiros do ransomware.live sem modificação **(simulado)**, metadados e nomes, verificador básico, yara-python e `yarac` **(simulados)**, biblioteca ligada ao grafo, exportação, códigos HTTP e ids do dashboard |
| test_html_dashboard.py (v2.3.0) | tabelas de rotas `KG`, `RW`, `AUTH`, `TD`, `ACT`, `YARA`, `SHODAN` e `SF` existem na API com o mesmo método e são usadas; 15 áreas; botões com manipuladores; helper de fetch com CSRF e redirecionamento em `auth_required`; página de login autocontida (sem CDN, `prefers-reduced-motion`, "animação ilustrativa") |

### QA funcional no navegador (Chromium headless)

Roteiro `_harness/qa230.mjs` (fora do pacote) clicou em todos os botões, filtros e exportações das 15 áreas e subabas, no servidor do harness com login real e no preview. Resultado por área/botão/endpoint em `docs/archive/QA_FUNCIONAL_v2.3.0.md`.

### Fora do ambiente de construção (v2.3.0)

- API PRO e v2 reais do ransomware.live (nomes de campos pendentes de validação com chave real).
- SpiderFoot real em modo ativo (nomes de módulos a conferir com `sf.py -M`), subfinder, dnsx, naabu, httpx e nuclei reais (opções e formatos JSON a conferir com as versões instaladas).
- uvicorn e Streamlit reais (o harness usa substitutos), PowerShell real, instaladores ProjectDiscovery com download.


## v2.4.0 — etapa 1 (2.4.0-beta.1): Elasticsearch/OpenSearch, busca global, Shodan Exploits e Honeyscore

Testes marcados com **(simulado)** usam o **cluster falso em memória** (`tests/fake_es.py`) ou HTTP falso do Shodan; nenhum contata Elasticsearch, OpenSearch ou Shodan reais.

| Arquivo | Cobre |
|---|---|
| test_storage_es.py **(simulado)** | criação de políticas ILM (`cti-raw-policy`, `cti-news-policy`), modelos de índice com mapeamento explícito (`dynamic: false`, `keyword`/`text`, `date`, `ip`, `nested`), aliases de leitura/escrita com `is_write_index`, idempotência do `storage-init`; OpenSearch com ISM (`ism_template`, `if_seq_no`) e espelho da auditoria somente-inclusão (`create`); outbox com `refresh=wait_for`, versão externa (`external_gte`) e ids determinísticos (atualização/exclusão sem duplicar), mesmo objeto STIX → 1 documento; cluster fora do ar sem quebrar a escrita local e retomada; dead-letter (400) × nova tentativa (429); índices não inicializados → nada é gravado; atualização na geração certa após *rollover*; evidência bruta aparada em índice próprio; migração (ensaio sem envio, contagens, fora da retenção, verificação por contagem e checksums, idempotente, `--reset` sem duplicar, nunca apaga o SQLite, retomada após falha no 2º lote, migração antiga não sobrescreve versão mais nova); `search_after` sem duplicatas; agregações dos indicadores; busca global (texto, IOC exato, facetas, destaque); busca do grafo no cluster com volta ao SQLite; troca de backend (gatilhos ligados/desligados, "migração recomendada"); API key e usuário/senha do cofre, redação de credenciais em erros/status; TLS (padrão, CA própria, opção explícita com aviso, erro TLS); validação de URL (sem credenciais/consulta/caminho, público recusado, `http` só com opção e loopback); 403/429/500/503 com mensagens em pt-BR e nova tentativa no 429; cluster vermelho recusa `storage-init`; rotas `/api/storage/*` e `/api/search` (admin × analista, 409 no SQLite, erros mapeados); CLI `storage-*`; botões do dashboard × rotas reais (tabela `STORE`) |
| test_shodan_exploits.py **(simulado)** | só metadados de exploits (o campo `code` nunca é guardado, devolvido nem indexado), links por fonte, cache com TTL, limite local de créditos e de CVEs por execução, 401/402/403/404/429 sem vazar a chave, limites do Honeyscore (0,3 / 0,5 / 0,9 e limite configurável), Honeyscore e exploits na Análise de IOC só como explicação (sem alterar o risco do IP; +10 para CVE com exploit), nenhuma chamada sem a API utilizável, nova ordem da fila "Corrigir primeiro" (1–7), enriquecimento dos achados com exploit público, rotas da API e cache espelhado no Elasticsearch simulado |
| test_knowledge.py (ajustado) | interface de armazenamento: `elasticsearch` e `opensearch` implementados (antes nomes reservados) |
| test_active.py (ajustado) | nova numeração da fila (CVSS = 5, serviço exposto = 6) |
| test_v110.py (ajustado) | verificação de termos proibidos por SHA-256 (o termo não aparece nem codificado); cofre legado com verificador sintético (mesmo mecanismo por SHA-256) |

### Execuções da suíte no backend de cluster (simulado)

`tests/conftest.py` aceita `CTI_TEST_STORAGE=elasticsearch|opensearch`: a suíte inteira roda com `CTI_STORAGE_BACKEND` no cluster falso e, ao fim de **cada** teste, confere que a fila do outbox esvaziou, que não houve recusas e que **cada tabela de inteligência tem no cluster o mesmo número de documentos que linhas no SQLite** (bancos legados passam pela migração antes da conferência). Resultados em `RELATORIO_VALIDACAO.md`.

### QA funcional no navegador (Chromium headless)

`_harness/qa240.mjs` (fora do pacote) clicou em todos os botões das 15 áreas, da sub-área SpiderFoot e das abas (inclusive ⚙️ Configurações › 🗄️ Banco de dados e a busca global) no servidor do harness com login real — backend SQLite (consultas desligadas) e backend Elasticsearch **simulado** (consultas ligadas, fontes simuladas) — e na prévia. Detalhes em `docs/archive/QA_FUNCIONAL_v2.4.0-beta.1.md` (etapa 1) e `docs/archive/QA_FUNCIONAL_v2.4.0-beta.2.md` (etapa 2).

### Fora do ambiente de construção (v2.4.0-beta.1)

- Elasticsearch 8.x e OpenSearch 2.x reais (ILM/ISM em execução, `_cat` reais, desempenho do `_bulk`), Kibana e o Docker Compose de laboratório.
- Shodan Exploits API e Honeyscore reais (formato exato das respostas, consumo real de créditos por plano).


## v2.4.0 — etapa 2 (2.4.0-beta.2): inferência e decaimento

| Arquivo | Cobre |
|---|---|
| test_inference_decay.py | regra IOC → grupo via malware (confiança menor, "inferido", nunca "confirmado" mesmo com 2 fontes, bundle com `x_cti_inferred`), proveniência com regra e arestas de origem, relação explícita vence, idempotência e retração quando a aresta de origem some, liga/desliga por regra pela API (admin × analista 403), setor/país pelas vítimas alegadas com mínimo de vítimas e sem encadeamento, meias-vidas por tipo (IP 7, domínio 30, hash 180) e `valid_until`, vencidos fora dos feeds JSON/CSV/STIX e do bundle (salvo `include_expired`), revalorização por novo avistamento, configuração e validação (422), rotas `/api/inference/*` e `/api/decay/*`, agendador desligado com 0, contrato do dashboard (tabela `INFDEC`) |

A suíte inteira roda também com `CTI_TEST_STORAGE=elasticsearch` (conferência de paridade inclui `kb_inferences` e `ioc_decay`); o arquivo novo também com `CTI_TEST_STORAGE=opensearch`.

## v2.4.0 — etapa 3 (2.4.0-beta.3): TAXII 2.1, feeds, CrowdStrike Falcon, Wazuh, fila de envio e avistamentos

| Arquivo | Cobre (contratos SIMULADOS em `tests/fake_ext.py`) |
|---|---|
| test_sharing.py | política de saída (HTTPS, credencial na URL, loopback/RFC 1918/IPv6/metadados por IP e por DNS, lista interna do `.env`, redirecionamento, limite de tamanho, redação); descoberta TAXII só na mesma origem e `Accept` TAXII 2.1; importação com 3 páginas (`next`), marcações/tipos ignorados por motivo, `x_cti_*` descartado, teto de confiança, TLP recebido mantido, indicador → observável `based-on`, relação, proveniência e cursor `added_after`; deduplicação pelo id STIX; credencial errada redigida; validação de feeds; RSS (+ IOCs citados), CSV e JSON com mapeamento, pré-visualização; agendador; servidor TAXII desligado por padrão, 401/`WWW-Authenticate`, token só em SHA-256, escopo por coleção, 406, filtros TLP (AMBER só na coleção, RED nunca), vencidos/sem score/relações fora, `limit`/`next`/`more`, `match[type]`, `added_after`, manifesto, objeto por id, revogação, quadro de sincronização; **sincronização entre instâncias** (cliente TAXII → servidor do próprio CTI por ponte simulada); Falcon OAuth2 (cofre bloqueado, credencial errada sem segredo, 429 com nova tentativa e esgotado, nuvem EU-1, `prevent` não pode ser padrão); fila Falcon (candidatos, tipos não suportados, `prevent` só hash e com confirmação, nada enviado antes da aprovação, dry-run sem segredos, envio, revisão de validade → remoção proposta sem duplicar, envio da remoção); alertas Falcon → avistamentos só de IOCs conhecidos com host e contexto malware/grupo; Wazuh (SSRF/lista interna, padrão de índice, JWT, CDB com chave entre aspas, reinício pendente e só com `REINICIAR`, guia de regras; indexador somente `_search` em `wazuh-alerts-*` com janela limitada); permissões (analista 403 nas ações de administrador, pode propor e ver prévia), auditoria, contrato do painel e cofre |

A suíte inteira roda também com `CTI_TEST_STORAGE=elasticsearch` (paridade SQLite × cluster simulado ao fim de cada teste); `test_sharing.py` também com `CTI_TEST_STORAGE=opensearch`. Resultados da 2.4.0-beta.3: SQLite 384 testes (383 ok), Elasticsearch simulado 384 (383 ok), OpenSearch simulado 17/17 — a única falha é a ambiental conhecida `test_runtime_doctor_without_port_probe`.

### QA funcional no navegador (Chromium headless, 2.4.0-beta.3)
20 telas (15 áreas + sub-áreas SpiderFoot, Feeds, Servidor TAXII, Fila de envio, Avistamentos) e todas as abas, cada botão: 278 cliques no servidor SQLite, 278 no servidor com Elasticsearch simulado e 266 na prévia; 0 erros JavaScript, 0 `console.error`, sem estouro horizontal em 1366/1920 px. Respostas 4xx/5xx esperadas (validações, travas da fila de aprovação, fontes sem rede) justificadas em `docs/archive/QA_FUNCIONAL_v2.4.0-beta.3.md`. Smoke HTTP: 28/28 (SQLite) e 35/35 (Elasticsearch simulado).

### Fora do ambiente de construção (2.4.0-beta.3)
Servidor TAXII 2.1 real de terceiros, CrowdStrike Falcon real (escopos, campos de Alerts, `prevent`/expiração por tipo), Wazuh 4.x real (API, CDB, reinício, campos do indexador), TLS com CA interna, proxy reverso HTTPS na frente do `/taxii2/`.

## v2.4.0 — etapa 4 (2.4.0): tlsx, uncover, asnmap, vulnx e notify

| Arquivo | Cobre (subprocesso SIMULADO em `tests/fake_pd4.py`) |
|---|---|
| test_pd_extra.py | tlsx: comando (lista, portas, enumeração de cifras opcional), parser tolerante (linhas inválidas), achados (vencido, vencendo, autoassinado, nome divergente, protocolo legado, cifras inseguras), trava do perfil ativo (sem cofre, confirmação errada, fora do escopo → 403), hosts fora do escopo nunca passados ao tlsx e respostas fora do escopo descartadas, histórico novo → persistente → corrigido só nos hosts que responderam, entrada na fila "Corrigir primeiro", score opcional desligado por padrão, validação de portas, auditoria, binário ausente (409 e "não encontrado"), versão do vulnx por `vulnx version`; uncover: chaves nunca no argv nem no ambiente (provider-config temporário, apagado; 0600/0700 onde o FS respeita), sintaxe por motor, motor sem chave pulado, resultados fora do escopo descartados, "visto por <motor>" nunca confirmado, contagem diária e limite, consultas externas desligadas (403), cofre bloqueado (409), ASN só com faixas autorizadas; asnmap: `PDCP_API_KEY` só no ambiente, consulta validada, sugestões com tamanho e situação no escopo, **nada adicionado sozinho**, aceitar exige cofre (401) e autorização completa (422), descartar; vulnx: comando, objeto/lista/`results`/JSONL, metadados de PoC (sem código), consultas externas desligadas (403), cache, 404/422, enriquecimento da fila (selo template nuclei, PoC → exploit público, prioridade); notify: desligado por padrão (chave geral, eventos e canais), ligar exige canal, validação de e-mail, envio com provider-config temporário, mensagem sem token/URL com query/evidência bruta e sem detalhes TLP:RED, deduplicação, limite por hora (suprimido), evento desligado, Enviar teste auditado, erro redigido, binário ausente ("não enviado"), webhook recusado pela política de saída, gatilho por achado crítico novo do tlsx (persistente não renotifica), itens 🆕 de risco alto; permissões (analista 403 em todas as ações, 200 nas leituras), cofre e contrato do painel (tabela `E4` × rotas reais, chamadas `e4()`, botões ligados) |

A suíte inteira roda com SQLite e com `CTI_TEST_STORAGE=elasticsearch`; `test_pd_extra.py` e `test_sharing.py` também com `CTI_TEST_STORAGE=opensearch`. Resultados da 2.4.0: SQLite 396 testes (395 ok), Elasticsearch simulado 396 (395 ok), OpenSearch simulado 12/12 (`test_pd_extra.py`) + 17/17 (`test_sharing.py`) — no ZIP extraído — a única falha é a ambiental conhecida `test_runtime_doctor_without_port_probe`.

### QA funcional no navegador (Chromium headless, 2.4.0)
22 telas (15 áreas + sub-áreas SpiderFoot, Feeds, Servidor TAXII, Fila de envio, Avistamentos, TLS e superfície, Notificações) e todas as abas, cada botão; execuções **sequenciais**: 316 cliques (SQLite), 317 (Elasticsearch simulado) e 305 (prévia); 0 erros JavaScript, 0 `console.error`, sem estouro horizontal em 1366/1920 px. Detalhes em `docs/QA_FUNCIONAL_v2.4.0.md`. Smoke HTTP: 42/42 (SQLite) e 49/49 (Elasticsearch simulado).

### Fora do ambiente de construção (2.4.0)
Binários reais do tlsx, uncover, asnmap, vulnx e notify (opções e campos JSON), motores do uncover com créditos reais, chave da ProjectDiscovery Cloud, webhooks reais (Teams/Slack/Discord) e SMTP, Windows/PowerShell real dos instaladores.

## v2.4.1 — primeiro acesso no próprio dashboard

| Arquivo | Cobre |
|---|---|
| test_first_run.py (novo, 11 testes) | sem usuários: `/`, `/dashboard`, `/dashboard/` e `/docs` → 303 `/login`; `/login` com `data-setup="1"`, título "Primeiro acesso — crie o administrador", botão "Criar administrador e entrar", CSP e `no-store`; `/api/*` (inclusive `/api/auth/me`, `/api/admin/vault/status`, `/api/auth/users`) → 401 `setup_required`; bootstrap → sessão aberta sem novo login (cookie + mesmo CSRF de `/api/auth/me`), `/dashboard` 200, `/login` → `/dashboard`, CSRF continua exigido; outro cliente: login normal e `auth_required`; 409 depois do 1º usuário e auditoria (`success` "via painel", `refused`); política (curta, igual ao usuário, repetitiva → 422 auditado como `invalid`) e limite por IP (429 `locked` com `Retry-After`); etapa do cofre: sem CSRF 403, senha igual à de login 400, senha própria 200; pular deixa o cofre não inicializado; login desligado mantém o modo de desenvolvimento; CLI `user-status [--json]` (contagens sem nomes) antes/depois de `user-add --admin --password-stdin` (senha fora da saída); contrato da página (ids `lgForm`/`lgUser`/`lgPass`/`lgConfirm`, etapa 2, `X-CSRF-Token`) e do painel (`setup_required`, aviso único); scripts chamam `user-status --json`, mostram a mensagem do primeiro acesso e **não pedem senha** (sem `read -s`/`Read-Host`/`getpass`), `bash -n`; nenhuma senha no banco/auditoria |
| test_auth.py (ajustado) | o teste de 401/redirecionamento cria um usuário antes (sem usuários a resposta passou a ser `setup_required`) |
| test_v211_runtime.py, test_html_dashboard.py e demais (ajustados) | versão 2.4.1 e arquivos `docs/CTI_v2.4.1_*.html` |

A suíte inteira roda com SQLite e com `CTI_TEST_STORAGE=elasticsearch`. Resultados da 2.4.1: SQLite **407 testes (406 ok)** e Elasticsearch simulado **407 (406 ok)**, na pasta de trabalho e no ZIP extraído; a única falha é a ambiental conhecida `test_runtime_doctor_without_port_probe` (uvicorn/Streamlit reais ausentes no ambiente de construção).

### Smoke HTTP e navegador (2.4.1)
- Smoke do primeiro acesso com banco **vazio** (cookies reais, CSRF): **18/18** no servidor SQLite e **18/18** com Elasticsearch simulado; regressão da 2.4.0 com bancos semeados: **42/42** (SQLite) e **49/49** (Elasticsearch simulado).
- Chromium headless (execuções sequenciais, 1366×900): assistente em `/`, `/dashboard` e `/login`, validações no cliente (curta, confirmação divergente), política ao vivo e medidor, criação → etapa 2 → painel; fluxo **inicializar cofre** (SQLite) e fluxo **pular** (Elasticsearch simulado), aviso único, logout → login normal — 17 + 18 verificações, 0 erros JavaScript, 0 `console.error`. Prévia: 1ª tela no assistente, 12+ caracteres, etapa 2 avulsa, painel com o chip "Prévia · dados ilustrativos" (5 verificações) e compatibilidade com a apresentação que embute a prévia (`#lgUser`/`#lgPass`/`#lgConfirm` + `requestSubmit`, `pv-locked`, `showPage`) em 3 páginas, sem etapa do cofre nem aviso dentro do iframe (3 verificações); 0 erros JavaScript.

### Fora do ambiente de construção (2.4.1)
PowerShell/Windows real (`start_windows.ps1` com `user-status`, `-NoBrowser` e abertura do navegador), abertura real do navegador por `xdg-open`, uvicorn/FastAPI reais (o harness usa substitutos).

## v2.4.2 — EASY CTI e limpar pesquisas

| Arquivo | Cobre |
|---|---|
| test_cleanup.py (novo, 15 testes) | simulação com contagens por categoria/tabela sem apagar nada (inclui grafo com e sem MITRE e categoria inválida → erro); exclusão só das categorias escolhidas e padrão = todos os resultados; **nunca** altera usuários, cofre (chave continua legível), configurações, nomes monitorados, feeds, alvos/escopo, modelos de takedown, regras YARA, TAXII, regras de inferência e `kb_meta` (hash do conteúdo antes/depois); auditoria com quem/categorias/contagens e sem conteúdo; grafo mantendo a referência MITRE (objetos, relação, aliases e proveniência do ATT&CK ficam; inferências saem) e sem ela (grafo inteiro + marca da importação); takedown e fila só quando escolhidos; backup pela API do SQLite em `backups/` íntegro (`integrity_check`), com os dados de antes, rotação `CTI_CLEANUP_KEEP_BACKUPS` e `--sem-backup`; 409 com varredura em andamento (thread `cti-ativo-*` e execução recente "em andamento" no banco); API: prévia, 400 sem `APAGAR` exato/sem categorias, 200 com backup, KPIs zerados, auditoria `success`/`refused`; 409 com job simulado; 403 para analista, 403 sem CSRF/CSRF errado, 401 sem sessão; Elasticsearch **e** OpenSearch simulados: `_count` na prévia, `_delete_by_query` por índice com contagens, outbox vazio, grafo parcial pelo outbox (contagens por índice), demais índices intactos; cluster fora do ar → exclusões na fila e enviadas depois; CLI `cleanup --simular`, cancelamento sem `APAGAR`, `--incluir-takedown`, `--incluir-grafo --sem-mitre --sim --sem-backup`, `--json`; `limpar_pesquisas.py` fora do pacote; contrato do cartão no dashboard |
| test_brand.py (novo, 3 testes) | "EASY CTI" no login (título, "Entrar no EASY CTI", rótulo, logotipo SVG, favicon) e no dashboard (título, barra lateral "EASY CTI" + "Threat Intelligence · v2.4.2", rodapé, trilha); arquivos de `docs/brand/` (SVG sem recursos externos, ICO válido); `app.title == "EASY CTI API"`, `/health` com `product`, `/favicon.ico` e `/favicon.svg` públicos; nomes técnicos inalterados (`prog="cti"`, prefixo `cti-`, scripts) |
| test_config_scripts.py (ajustado) | mensagem "outra versão do EASY CTI" nos scripts de início; `.ps1` continuam em UTF-8 com BOM |
| tests/fake_es.py (ajustado) | `_delete_by_query` no cluster simulado |
| demais (ajustados) | versão 2.4.2 e arquivos `docs/CTI_v2.4.2_*.html` |

A suíte inteira roda com SQLite e com `CTI_TEST_STORAGE=elasticsearch`. Resultados da 2.4.2: SQLite **427 testes (426 ok)** e Elasticsearch simulado **427 (426 ok)**, na pasta de trabalho e no ZIP extraído; a única falha é a ambiental conhecida `test_runtime_doctor_without_port_probe` (uvicorn/Streamlit reais ausentes no ambiente de construção).

### Smoke HTTP e navegador (2.4.2)
- Smoke HTTP (cookies reais, CSRF): primeiro acesso com banco vazio **18/18** (SQLite) e **18/18** (Elasticsearch simulado); regressão com bancos semeados + marca + limpeza (`/health` com `product`, `/favicon.ico`, prévia com 19 categorias, 400 sem APAGAR, 403 sem CSRF, 200 com backup, KPIs zerados, contagens por índice no cluster simulado) **50/50** (SQLite) e **59/59** (Elasticsearch simulado).
- Chromium headless (execuções sequenciais, 1366×900), cartão **🧹 Limpar pesquisas** no servidor real do harness com bancos semeados fictícios: SQLite **19/19** e Elasticsearch simulado **19/19** — 19 categorias com contagens ao vivo, padrão (16 resultados marcados; Grafo, Takedown e Fila desmarcados), "manter referência MITRE" aparece marcado com o Grafo, "marcar todos", **Simular** sem apagar, diálogo que só habilita com **APAGAR** exato, Esc cancela, exclusão com aviso de contagens + backup, contagens zeradas, Grafo intacto, KPI Investigações = 0, atalho do Histórico, sem estouro horizontal e analista sem cartão/atalho (API 403). Prévia: cartão com dados ilustrativos **18/18** (exclusão simulada zera as contagens e os KPIs ilustrativos), primeiro acesso da prévia **5/5** e compatibilidade com a apresentação que embute a prévia (`#lgUser`/`#lgPass`/`#lgConfirm` + `requestSubmit`, `pv-locked`, `showPage`) em 3 páginas **3/3** (com o `chrome-headless-shell`; com o Chromium completo a página KEV dentro do iframe não respondeu no ambiente de construção — também com a prévia da 2.4.1, logo não é regressão). Marca: login e barra lateral **4/4** (título, "Entrar no EASY CTI", logotipo SVG 56/44 px, favicon público). 0 erros JavaScript e 0 `console.error` em todas as execuções.

### Fora do ambiente de construção (2.4.2)
Elasticsearch/OpenSearch reais (`_delete_by_query` com milhões de documentos, rollover e permissões `delete` do papel do CTI), PowerShell/Windows real, uvicorn/FastAPI reais, renderização do favicon nos navegadores reais (Edge/Firefox/Safari) e fontes do logotipo em outros sistemas (o texto do SVG usa Inter/Segoe UI/Roboto/Arial).
