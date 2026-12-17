# CTI v2.4.0 — notas de versão

Projeto pessoal, sem vínculo com empregador ou empresa real; todos os exemplos são fictícios (exemplo-marca.com, Empresa Exemplo Ltda, example.com e faixas de documentação 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).

A v2.4.0 foi entregue em 4 etapas (`docs/ROADMAP.md`; resumo em `docs/ENTREGA_FINAL_v2.4.0.md`): **etapa 1** Elasticsearch/OpenSearch, busca global, Shodan Exploits e Honeyscore · **etapa 2** inferência explicável e decaimento de IOCs · **etapa 3** TAXII 2.1, feeds, CrowdStrike Falcon e Wazuh · **etapa 4** ProjectDiscovery (tlsx, uncover, asnmap, vulnx, notify) e QA final. Pacote único Windows + Linux/Ubuntu. Atualização aditiva: bancos da v2.3.0 continuam funcionando sem migração obrigatória.

## Etapa 4 — 2.4.0 (16/12/2026): ProjectDiscovery — tlsx, uncover, asnmap, vulnx e notify

Mesmo padrão de subprocesso das ferramentas da v2.3.0 (`cti/pdtools.py`): sem shell, lista de argumentos, tempo limite, versão detectada, JSON/JSONL tolerante a linhas inválidas, PATH ou `CTI_<FERRAMENTA>_PATH`, `CTI_<FERRAMENTA>_ENABLED`, auditoria e estado "não encontrado" explicado. **Segredos nunca na linha de comando**: `PDCP_API_KEY` só no ambiente do processo; chaves do uncover e webhooks/SMTP do notify num provider-config temporário (pasta 0700, arquivo 0600) apagado ao terminar. Detalhes: `docs/PROJECTDISCOVERY.md`.

### 1. tlsx — postura TLS (`cti/tlsx_posture.py`) — 🔌 Integrações › 🔐 TLS e superfície
- **ATIVO**, com as travas do perfil ativo (escopo com autorização válida, administrador + cofre, confirmação, nome do alvo digitado, janela); hosts = alvo + inventário + hosts com achados TLS anteriores, cada um conferido contra o escopo.
- Versões de protocolo, cifras, validade/dias restantes, SANs, autoassinado, nome divergente, cadeia não confiável, revogado, SSL 3.0/TLS 1.0/1.1 e cifras fracas/inseguras → **achados de postura** na fila **Corrigir primeiro** (evidência "observado na conexão TLS (tlsx)"), deduplicados, com histórico **novo → persistente → corrigido** (corrigido só nos hosts que responderam).
- Tabela de certificados/protocolos por serviço, execuções e diferença por execução; **contribuição opcional no score da postura** (administrador, **desligada por padrão**).

### 2. uncover — buscadores de internet, passivo (`cti/uncover.py`)
- Shodan, Censys, FOFA, ZoomEye, Netlas e Hunter com chaves do cofre; **somente** itens do escopo com autorização válida ou ASN com faixas já autorizadas; resultados fora do escopo descartados.
- Resultados rotulados **"visto por <motor>"**, nunca confirmados; deduplicação com primeira/última vez; **nota de créditos/cota** e limites locais (`CTI_UNCOVER_LIMIT`, `CTI_UNCOVER_DAILY_QUERIES`).

### 3. asnmap — sugerir escopo (`cti/asnmap.py`)
- ASN/faixas por domínio, IP, ASN ou organização (exige `PDCP_API_KEY`), com tamanho de cada faixa e situação no escopo. **Só sugere**: **Adicionar ao escopo…** é ação do administrador com registro de autorização (responsável, referência, validade; dupla confirmação para faixas grandes); **Descartar** apenas marca a sugestão.

### 4. vulnx — inteligência por CVE (`cti/vulnx.py`)
- O **cvemap foi renomeado para vulnx** e a API antiga do cvemap foi descontinuada em 01/08/2025: o CTI integra o vulnx (`vulnx --json --silent --disable-update-check id …`), com cache de 24 h e `PDCP_API_KEY` opcional.
- KEV (e uso por ransomware), EPSS, CVSS, PoC pública (metadados — nunca código) e **template nuclei disponível** → selo **🧪 template nuclei disponível** e explicação na fila "Corrigir primeiro"; PoC pública conta como exploit público. Consulta manual por CVE na aba › CVE (vulnx). Marcado "validar com a versão instalada".

### 5. notify — alertas (`cti/notify.py`) — 🔌 Integrações › 🔔 Notificações
- **Desligado por padrão** (chave geral, eventos e canais). Eventos: **achado crítico novo** (varredura ativa e tlsx), **item 🆕 de risco alto** (marca, redes sociais, vazamentos) e **avistamentos Falcon/Wazuh**. Canais: Teams, Slack, Discord e e-mail (SMTP) — URLs e senha só no cofre (`NOTIFY_*`), webhooks pela política de saída.
- Mensagens sem segredos e sem evidência bruta (URLs sem query string, redação, **TLP:RED nunca detalhado**), lote de até 10 itens, **limite por hora** (padrão 10) e deduplicação por item; **Enviar teste** (administrador), histórico com prévia e auditoria.

### 6. Painel, instaladores e versão
- 🔌 Integrações: card **🧰 ProjectDiscovery** com estado, caminho, versão (**Testar**) e atalhos para as sub-áreas **🔐 TLS e superfície** (abas tlsx, uncover, asnmap, vulnx) e **🔔 Notificações**. Novas credenciais no cofre: `PDCP_API_KEY`, `UNCOVER_*`, `NOTIFY_*`.
- Instaladores: `./install_ubuntu.sh --install-projectdiscovery` (10 ferramentas) ou `--install-pd-extras` (só as 5 novas); Windows `-InstallProjectDiscovery` / `-InstallProjectDiscoveryExtras` — **só instalam**, nenhuma varredura/consulta/notificação.
- Versão **2.4.0** (API, painel, README, `VERSION`); selos de etapa/beta removidos.

### Endpoints novos
`GET /api/pd/overview`; `GET /api/tlsx/status`, `POST /api/tlsx/scan`, `GET /api/tlsx/runs`, `GET /api/tlsx/runs/{id}`, `GET /api/tlsx/findings`, `GET /api/tlsx/hosts`, `GET|POST /api/tlsx/settings`; `GET /api/uncover/status`, `POST /api/uncover/search`, `GET /api/uncover/results`; `GET /api/asnmap/status`, `POST /api/asnmap/lookup`, `GET /api/asnmap/suggestions`, `POST /api/asnmap/suggestions/{id}/accept`, `POST /api/asnmap/suggestions/{id}/dismiss`; `GET /api/vulnx/status`, `GET /api/vulnx/cve/{cve}`, `POST /api/vulnx/settings`; `GET /api/notify/status`, `POST /api/notify/settings`, `POST /api/notify/test`, `GET /api/notify/messages`. `POST /api/active/tools/{ferramenta}/test` aceita as 5 ferramentas novas. Comando novo: `python -m cti pd-status [--versao] [--json]`. `GET /api/posture/latest/{domínio}` inclui `tls_adjustment` quando a opção está ligada.

### Simulado
tlsx, uncover, asnmap, vulnx e notify foram exercitados **somente com subprocesso simulado** (`tests/fake_pd4.py`, `tests/test_pd_extra.py`) — **validar com as versões instaladas** (opções e campos JSON conferidos na documentação pública).

### Validação final
`RELATORIO_VALIDACAO.md`, `docs/QA_FUNCIONAL_v2.4.0.md`, `docs/TEST_MATRIX.md` e `docs/ENTREGA_FINAL_v2.4.0.md`.

## Etapa 3 — 2.4.0-beta.3 (16/12/2026): TAXII 2.1, feeds, CrowdStrike Falcon e Wazuh

### 1. Feeds de ameaças (`cti/feeds.py`, `cti/taxii_client.py`) — 🔌 Integrações › 📥 Feeds de ameaças
- **Cliente TAXII 2.1:** discovery, raízes de API, coleções e objetos com paginação (`next`/`more`, ou `X-TAXII-Date-Added-Last`) e cursor **`added_after`** por feed; `Accept: application/taxii+json;version=2.1`; autenticação básica, API key (cabeçalho configurável) ou Bearer com credencial num *slot* do cofre (`FEED_CREDENTIAL_1…6`); raízes só na mesma origem.
- **RSS/Atom** (itens → `report` STIX, extração opcional de IOCs citados) e **CSV/JSON de IOCs** com **mapeamento de campos** na tela (coluna → valor/tipo/confiança/primeira e última vez visto, tipo fixo ou detectado, caminho JSON, delimitador) e **pré-visualização** que não grava nada.
- Por feed: URL fixa validada, **TLP padrão**, **confiança** (padrão e teto), **importação agendada** (15 min a 7 dias). **Deduplicação pelo id STIX**, **relatório de proveniência por importação** (`report` STIX + contagens de novos/atualizados/duplicados/ignorados por motivo, páginas e cursor). Grava na base STIX: funciona com SQLite e Elasticsearch/OpenSearch (outbox).
- **Política de saída** (`cti/egress.py`): HTTPS, sem redirecionamento, limites de tamanho/tempo, destinos internos recusados salvo `CTI_EGRESS_INTERNAL_ALLOWLIST` (anti-SSRF), rede acessada antes da transação de escrita.

### 2. Servidor TAXII 2.1 somente leitura (`cti/taxii_server.py`) — 📤 Servidor TAXII
- `/taxii2/` (discovery), `/taxii2/cti/` (raiz), `collections/`, `collections/{id}/`, `objects/` (com `added_after`, `limit`, `next`, `match[type]`, `match[id]`), `objects/{id}/` e `manifest/`; `Content-Type: application/taxii+json;version=2.1`, cabeçalhos `X-TAXII-Date-Added-*`, 406 para `Accept` incompatível. **Desligado por padrão.**
- **Tokens dedicados** (administrador): SHA-256 em repouso, exibidos uma vez, validade, revogação, **escopo por coleção**, 120 req/min.
- **TLP:** CLEAR/GREEN por padrão; AMBER só se habilitado **na coleção**; **RED nunca**. Filtro por tipo; **vencidos/decaídos** e observáveis sem score excluídos; inferências só por opção; hosts de avistamentos nunca saem. Prévia do conteúdo por coleção.
- **Sincronização entre instâncias:** outra instância assina pelo cliente TAXII (Bearer); quadro "🔁 Sincronização" com último acesso, requisições e objetos servidos por token.

### 3. CrowdStrike Falcon (`cti/falcon.py`) e Wazuh (`cti/wazuh.py`)
- **Falcon:** OAuth2 *client credentials* (cofre `FALCON_CLIENT_CREDENTIALS`), nuvem US-1/US-2/EU-1/US-GOV-1, renovação de token, 429 com espera, erros em pt-BR e segredos redigidos; IOC Management (`detect` padrão; **`prevent` só hashes e só com confirmação do administrador por IOC**), severidade pelo score, **expiração = `valid_until` do decaimento**; **Alerts** (janela 1–168 h) → avistamentos.
- **Wazuh:** API do manager com JWT (`WAZUH_API_CREDENTIALS`) → **listas CDB** por tipo (`cti_ip`, `cti_domain`, `cti_url`, `cti_hash`, `cti_email`), guia de regras/`ossec.conf`, **reinício nunca automático** (comando documentado ou botão com `REINICIAR` digitado); **indexador** com cliente separado **somente leitura** (`WAZUH_INDEXER_CREDENTIALS`, só `wazuh-alerts-*`, janela limitada) → avistamentos.
- **📮 Fila de envio** (`cti/push_queue.py`): propor (analista) → aprovar/rejeitar por IOC (administrador) → **prévia dry-run** com as requisições exatas → enviar aprovados; **revisão de validade** gera **propostas** de remoção (vencidos) e de nova validade (revalorizados) — sem exclusões silenciosas.
- **👁️ Avistamentos** (`cti/sightings.py`): só IOCs conhecidos viram `sighting` STIX ligando host (como devolvido pela fonte) ↔ IOC ↔ malware/grupo; revalorizam o IOC no decaimento.
- 🔌 Integrações ganhou cards com estado, **Testar conexão**, última sincronização e erros para Feeds, Servidor TAXII, Falcon e Wazuh.

### Endpoints novos
`/api/feeds` (GET/POST), `/api/feeds/{id}` (DELETE), `/api/feeds/{id}/run`, `/api/feeds/{id}/test`, `/api/feeds/{id}/runs`, `/api/feeds/runs`, `/api/feeds/runs/{id}`, `/api/feeds/taxii/discover`, `/api/feeds/preview`; `/api/taxii-server/status`, `/enabled`, `/collections` (POST/DELETE), `/collections/{id}/preview`, `/tokens`, `/tokens/{id}/revoke`; `/taxii2/…` (protocolo); `/api/falcon/status|settings|test|alerts/import`; `/api/wazuh/status|settings|test|alerts/import|rules-guide|restart`; `/api/push/queue|candidates|propose|{id}/approve|{id}/reject|dry-run|send|expiry-review`; `/api/sightings`; `/api/integrations/overview`.

### Simulado
TAXII remoto, feeds, Falcon e Wazuh foram exercitados **somente com serviços simulados** (`tests/fake_ext.py`, testes de contrato rotulados). Caminhos tirados da documentação pública conhecida — **validar com a versão instalada/tenant** (`docs/TAXII.md`, `docs/CROWDSTRIKE.md`, `docs/WAZUH.md`).

## Etapa 2 — 2.4.0-beta.2 (16/12/2026): inferência explicável e decaimento de IOCs

### 1. Inferência (`cti/knowledge/inference.py`)
- Regras fixas e documentadas: **IOC → grupo via malware** (hash `indicates` malware ∧ malware usado por / atribuído a grupo ⇒ `related-to` inferido), **grupo → setor/país** pelas vítimas alegadas do ransomware.live (mínimo de vítimas configurável) e **IOC → setor/país** via grupo.
- Relações inferidas com confiança **menor** que as de origem, situação **"inferido"** (nunca "confirmado"), **tracejadas em roxo** no grafo, `x_cti_inferred`/`x_cti_rule`/`x_cti_source_edges` no STIX. Só arestas explícitas como entrada (sem encadeamento); evidência explícita vence; retração automática.
- Proveniência lista a **regra e as arestas de origem**. Liga/desliga por regra (administrador), **Executar agora** e execução agendada (`CTI_INFERENCE_INTERVAL_MINUTES`, padrão 360).

### 2. Decaimento (`cti/knowledge/decay.py`)
- Score atual = original × 0,5^(idade/meia-vida) por tipo: **IP/URL 7 dias**, **domínio/e-mail 30**, **hash 180** (configuráveis), `valid_until`, limite de vencimento (20).
- **Vencidos fora** do novo feed de IOCs (`/api/decay/feed` JSON/CSV/STIX) e das exportações STIX do grafo; **revalorização** quando avistados/investigados de novo.
- 🕸️ Grafo › **⏳ Decaimento de IOCs**: score atual × original, válido até, curva de decaimento, feeds; painel do observável mostra o score atual.

### Endpoints novos
`GET /api/inference/rules`, `POST /api/inference/rules/{regra}`, `POST /api/inference/run`, `GET /api/inference/runs`, `GET /api/inference/edges`, `GET|POST /api/decay/settings`, `POST /api/decay/refresh`, `GET /api/decay/iocs`, `GET /api/decay/iocs/{id}`, `GET /api/decay/feed`; `include_expired` nas rotas de bundle.

Detalhes: `docs/INFERENCIA_E_DECAIMENTO.md`. Validação: `docs/archive/RELATORIO_VALIDACAO_v2.4.0-beta.2.md` e `docs/archive/QA_FUNCIONAL_v2.4.0-beta.2.md`.

## Etapa 1 — 2.4.0-beta.1 (16/12/2026): Elasticsearch, busca global, Shodan Exploits e Honeyscore

### 1. Elasticsearch 8.x como armazenamento principal dos dados de inteligência
- Backend **`elasticsearch`** (Elasticsearch 8.x) e **`opensearch`** (OpenSearch 2.x, alternativa) em `cti/storage/`, via REST puro (`requests`, nenhuma dependência nova). Seleção por `CTI_STORAGE_BACKEND=sqlite|elasticsearch|opensearch` — **padrão `sqlite`**, para o CTI funcionar sem infraestrutura extra.
- **No cluster:** objetos/relações/relatórios/proveniência STIX, observáveis e histórico de investigações, achados passivos e ativos (postura, SpiderFoot, nuclei/naabu/httpx/dnsx/subfinder, com **evidência bruta aparada** em índice de retenção curta), cache do Shodan, notícias/menções/vazamentos, dados do ransomware.live (na base STIX) e biblioteca YARA. **No SQLite local, sempre:** usuários, sessões, cofre, configurações e auditoria (consistência imediata; espelho opcional da auditoria em índice somente-inclusão com `CTI_ES_AUDIT_MIRROR=true`).
- **Outbox transacional:** gatilhos SQLite registram cada mudança na mesma transação; o CTI envia por `_bulk` com `refresh=wait_for` logo após o commit; cluster fora do ar ou cofre bloqueado → nada se perde (fila + "Sincronizar agora"). **Versionamento externo** (migração nunca sobrescreve dado mais novo), **ids determinísticos** (id STIX / chave / SHA-256), dead-letter visível.
- **Índices por tipo** com **mapeamento explícito** (`keyword` × `text`, datas, `ip`, `nested`), **modelos de índice**, **aliases de leitura e escrita**, **ILM** (ISM no OpenSearch) com retenção configurável (evidência bruta 90 dias, notícias/menções 365 dias; *hot → delete*), paginação **`search_after`**, **agregações** para indicadores.
- **🔎 Buscar em tudo** (barra superior): busca textual em objetos STIX, investigações, achados, evidências, notícias, menções, vazamentos, Shodan e YARA, com destaque, filtros por tipo e "Carregar mais". Desabilitada (com explicação) no SQLite. A busca do grafo passa a usar o índice (`LIKE` → `multi_match`), com volta automática ao SQLite.
- **Migração:** `python -m cti storage-migrate --from sqlite --to elasticsearch [--dry-run] [--batch N] [--reset]` — idempotente, retomável, contagens por tipo, verificação (contagem + checksums de amostra), **nunca apaga o SQLite**. Também `storage-status`, `storage-init`, `storage-flush`.
- **⚙️ Configurações › 🗄️ Banco de dados:** backend atual, destino, TLS, credenciais, saúde/versão/índices/documentos do cluster, fila e dead-letter, **Testar conexão**, **Inicializar índices**, **1. Ensaio (dry-run)** → confirmação → **2. Migrar do SQLite** (progresso e verificação), **Sincronizar agora**, índices/aliases e indicadores por agregação.
- **Segurança:** TLS ligado por padrão (desligar só com opção explícita e aviso permanente), credenciais **só no cofre** (`ELASTICSEARCH_API_KEY` preferida ou `ELASTICSEARCH_CREDENTIALS`), redação em logs/erros, URL validada (sem SSRF; loopback/rede privada; público só com opção), papel de menor privilégio documentado (`cti-*`), nenhum índice criado sem mapeamento.
- **Laboratório:** `deploy/elasticsearch/` — Docker Compose Elasticsearch 8.15.3 + Kibana (**conferir o patch 8.x mais recente**), segurança e TLS com certificados gerados por contêiner *setup*, portas só em 127.0.0.1, limites de memória (~4 GB no total), volumes persistentes, script da API key de menor privilégio. Instalação nativa Windows/Ubuntu, heap da JVM, licença (ELv2/SSPL/AGPL — gratuito para uso pessoal/interno) e OpenSearch em `docs/ELASTICSEARCH.md`.

### 2. Shodan Exploits + Honeyscore
- **Exploits públicos por CVE** (`https://exploits.shodan.io/api/search?query=cve:…`, mesma chave do cofre): selo **💥 exploit público disponível** com fonte (ExploitDB/Metasploit/GitHub… conforme o retorno), data e link — **somente metadados; o código do exploit nunca é baixado, guardado ou exibido**. Cache (24 h), limite de CVEs por execução e o **limite diário local de créditos** (1 crédito contado por busca nova — estimativa conservadora).
- **Nova ordem da fila "Corrigir primeiro":** KEV + ransomware › KEV › **exploit público + EPSS alto** › EPSS alto › CVSS crítico/alto › serviço exposto de risco › demais.
- **Honeyscore** (`/labs/honeyscore/{ip}`) na Análise de IOC de IPs: score 0–1 e aviso **"possível honeypot"** a partir de 0,5 (`CTI_SHODAN_HONEYPOT_THRESHOLD`) — nunca confirmado, nunca sinal de malícia (só explicação).
- Rotas `GET /api/shodan/exploits/{cve}` e `GET /api/shodan/honeyscore/{ip}`; consulta manual no card do Shodan em 🔌 Integrações.

### Endpoints e comandos novos
- `GET /api/storage/status`, `POST /api/storage/test`, `POST /api/storage/init`, `POST /api/storage/migrate`, `GET /api/storage/migrate/status`, `POST /api/storage/flush`, `GET /api/storage/kpis`, `GET /api/storage/browse`, `GET /api/search`, `GET /api/shodan/exploits/{cve}`, `GET /api/shodan/honeyscore/{ip}`; `/health` informa o backend (`storage`).
- `python -m cti storage-status | storage-init | storage-migrate | storage-flush`.

### Outras mudanças
- O verificador legado do cofre (v1.0.0) passa a ser guardado só como SHA-256 (cofres antigos continuam abrindo).
- Versão `2.4.0-beta.1`; arquivos do painel `docs/CTI_v2.4.0_Dashboard_Completo.html` e `docs/CTI_v2.4.0_Login.html`.

### Atualização
1. Pare o CTI e faça backup de `data/`. Extraia o pacote e rode o instalador (o `.env` existente não é sobrescrito; compare com `.env.example`).
2. Nada muda até você escolher o Elasticsearch: o padrão continua `CTI_STORAGE_BACKEND=sqlite`.
3. Para adotar o Elasticsearch: `deploy/elasticsearch/README.md` → cofre (`ELASTICSEARCH_API_KEY`) → **Inicializar índices** → **Migrar do SQLite** → `CTI_STORAGE_BACKEND=elasticsearch` e reinicie.

### Validação
Ver `docs/archive/RELATORIO_VALIDACAO_v2.4.0-beta.1.md`, `docs/TEST_MATRIX.md` e `docs/archive/QA_FUNCIONAL_v2.4.0-beta.1.md`. O Elasticsearch/OpenSearch e o Shodan foram exercitados apenas por **cluster e HTTP simulados** (testes de contrato rotulados); a validação com cluster e chave reais está pendente no ambiente-alvo.
